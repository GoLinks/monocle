-- | The integrations tests entry point.
module Tests (main) where

import Control.Exception (bracket)
import Data.ByteString qualified as BS
import Data.ByteString.Lazy qualified as LBS
import Data.Text qualified as T
import Data.Vector qualified as V
import Database.Bloodhound qualified as BH
import Effectful.Servant qualified
import Lentille.Bugzilla.Spec
import Lentille.JiraSpec (jiraClientTests)
import Macroscope.Test (monocleMacroscopeTests)
import Monocle.Api.Jwt (OIDCEnv (..))
import Monocle.Api.Test (mkAppEnv, runAppEnv, withTestApi)
import Monocle.Backend.Documents (CachedAuthor (..), EDocType (ECachedAuthor))
import Monocle.Backend.Index qualified as I
import Monocle.Backend.Test
import Monocle.Client (MonocleClient (tokenM))
import Monocle.Client.Api (authGetMagicJwt, authWhoAmi, configGetGroupMembers, configGetGroups, crawlerCommitInfo)
import Monocle.Config qualified as Config
import Monocle.Env
import Monocle.Main (RootAPI, rootServer)
import Monocle.Prelude
import Monocle.Protob.Auth
import Monocle.Protob.Config (
  GetGroupMembersRequest (GetGroupMembersRequest),
  GetGroupMembersResponse (GetGroupMembersResponse, getGroupMembersResponseMembers),
  GetGroupsRequest (GetGroupsRequest),
  GetGroupsResponse (GetGroupsResponse, getGroupsResponseItems),
  GroupDefinition (GroupDefinition),
 )
import Monocle.Protob.Crawler
import Monocle.Protob.Crawler qualified as CrawlerPB
import Monocle.Search.Lexer qualified as L
import Monocle.Search.Parser qualified as P
import Monocle.Search.Query qualified as Q
import Monocle.Search.Syntax qualified as S
import Network.HTTP.Client (Request (method), httpLbs, parseRequest_, responseBody, responseStatus)
import Network.HTTP.Client qualified as HTTP
import Network.HTTP.Mock (withMockedManager)
import Network.HTTP.Types.Status qualified as HTTP
import Network.Wai (Request (pathInfo, rawPathInfo))
import Proto3.Suite (Enumerated (Enumerated, enumerated))
import Servant (Context (..))
import Servant.Auth.Server (defaultCookieSettings, defaultJWTSettings, generateKey)
import Test.Tasty
import Test.Tasty.HUnit
import Web.OIDC.Client qualified as O

import Monocle.Effects

main :: IO ()
main = withOpenSSL do
  setEnv "API_KEY" "secret"
  setEnv "CRAWLERS_API_KEY" "secret"
  integrationTests <- do
    elasticUrl <- lookupEnv "MONOCLE_ELASTIC_URL"
    case elasticUrl of
      Nothing -> do
        putTextLn "MONOCLE_ELASTIC_URL is missing, we skip integration test"
        pure []
      Just _ -> do
        setEnv "TASTY_NUM_THREADS" "1"
        pure
          [ monocleBackendQueriesTests
          , monocleMacroscopeTests
          , monocleApiTests
          ]

  defaultMain
    ( testGroup "Tests"
        $ [ monocleSearchLanguage
          , monocleConfig
          , bzClientTests
          , jiraClientTests
          ]
        <> integrationTests
    )

-- Create an AppEnv where the supply of a new config can be controled
mkAppEnvWithSideEffect :: Config.Config -> Config.Config -> TVar Bool -> IO AppEnv
mkAppEnvWithSideEffect config' newConfig reloadedRef = do
  bhEnv <- mkEnv'
  ws <- newMVar $ Config.mkWorkspaceStatus config'
  newWs <- newMVar $ Config.mkWorkspaceStatus newConfig
  jwk <- generateKey
  Config.setWorkspaceStatus Config.Ready ws
  let config = configSE (config', ws) (newConfig, newWs)
      aOIDC = OIDC Nothing (defaultJWTSettings jwk)
  pure $ AppEnv {..}
 where
  configSE conf confNew = do
    reloaded <- readTVarIO reloadedRef
    let (config, wsRef) = if reloaded then confNew else conf
    pure $ Config.ConfigStatus reloaded config wsRef

pattern UnknownIndexResp :: CommitInfoResponse
pattern UnknownIndexResp <-
  CommitInfoResponse
    { commitInfoResponseResult =
      Just
        ( CommitInfoResponseResultError
            Enumerated {enumerated = Right CommitInfoErrorCommitGetUnknownIndex}
          )
    }

pattern NamedEntity :: LText -> CommitInfoResponse
pattern NamedEntity name <-
  CommitInfoResponse
    { commitInfoResponseResult =
      Just
        ( CommitInfoResponseResultEntity
            CommitInfoResponse_OldestEntity
              { commitInfoResponse_OldestEntityEntity =
                Just
                  Entity {entityEntity = Just (EntityEntityProjectName name)}
              , commitInfoResponse_OldestEntityLastCommitAt = Just _
              }
          )
    }

pattern NoEntity :: CommitInfoResponse
pattern NoEntity <-
  CommitInfoResponse
    { commitInfoResponseResult =
      Just
        ( CommitInfoResponseResultError
            Enumerated {enumerated = Right CommitInfoErrorCommitGetNoEntity}
          )
    }

-- | When enforce_auth is on, an anonymous caller of author search must not learn
-- how many cached authors a workspace holds, or which workspace names have any.
-- The two populated workspaces intentionally store different counts so a response
-- that still performs the count cannot look the same for both.
alphaAuthorCount :: Int
alphaAuthorCount = 17

betaAuthorCount :: Int
betaAuthorCount = 29

alphaWorkspaceName :: Text
alphaWorkspaceName = "alpha-authors"

betaWorkspaceName :: Text
betaWorkspaceName = "beta-authors"

missingWorkspaceName :: Text
missingWorkspaceName = "gamma-missing"

testAuthorSearchCountHiddenWhenLoginRequired :: Assertion
testAuthorSearchCountHiddenWhenLoginRequired = do
  appEnv <- mkEnforceAuthAppEnv [Config.mkTenant alphaName, Config.mkTenant betaName]
  withAuthorSearchApi appEnv $ \manager -> do
    searchResp <- fetchAuthorSearch manager alphaWorkspaceName (Just "cached-author-1")
    assertBool "anonymous author-search disclosed a stored author id"
      $ not (bodyContains "cached-author-1" (snd searchResp))
    alphaResp <- fetchAuthorSearch manager alphaWorkspaceName Nothing
    betaResp <- fetchAuthorSearch manager betaWorkspaceName Nothing
    missingResp <- fetchAuthorSearch manager missingWorkspaceName Nothing
    let responses = [alphaResp, betaResp, missingResp]
    case fst <$> responses of
      status : rest ->
        assertBool
          "anonymous author-search status depended on the workspace, disclosing which names store authors"
          (all (status ==) rest)
      [] -> error "author-search returned no responses"
    for_ responses $ \(_, body) ->
      for_ [alphaAuthorCount, betaAuthorCount] $ \count ->
        assertBool
          ("anonymous author-search disclosed cached author count " <> show count)
          (not (bodyDisclosesCount count body))
 where
  alphaName = hardcodedIndexName alphaWorkspaceName
  betaName = hardcodedIndexName betaWorkspaceName

  bodyContains :: Text -> LByteString -> Bool
  bodyContains needle body = encodeUtf8 needle `BS.isInfixOf` LBS.toStrict body

  bodyDisclosesCount :: Int -> LByteString -> Bool
  bodyDisclosesCount n = bodyContains (show n)

  fetchAuthorSearch :: HTTP.Manager -> Text -> Maybe Text -> IO (Int, LByteString)
  fetchAuthorSearch manager indexName searchM = do
    let searchQuery = case searchM of
          Nothing -> ""
          Just search -> "&search=" <> search
        url = T.unpack $ "http://localhost/api/2/htmx/authors_search?index=" <> indexName <> searchQuery
        request = (parseRequest_ url) {method = "GET"}
    response <- httpLbs request manager
    pure (HTTP.statusCode (responseStatus response), responseBody response)

mkEnforceAuthAppEnv :: [Config.Index] -> IO AppEnv
mkEnforceAuthAppEnv workspaces = do
  bhEnv <- mkEnv'
  wsRef <- newMVar $ Config.Ready <$ Config.mkWorkspaceStatus config'
  jwk <- generateKey
  manager <- newOpenSSLManager
  sessionStoreStorage <- newMVar (mempty :: Map O.State O.Nonce)
  let provider = O.Provider providerConfiguration []
      oidc = O.setCredentials "test-client" "placeholder-client-secret" "http://localhost/api/2/auth/cb" (O.newOIDC provider)
      oidcEnv =
        OIDCEnv
          { oidc
          , manager
          , provider
          , redirectUri = "http://localhost/api/2/auth/cb"
          , sessionStoreStorage
          , providerConfig
          }
      aOIDC = OIDC (Just oidcEnv) (defaultJWTSettings jwk)
      config = pure (Config.ConfigStatus False config' wsRef)
  pure AppEnv {..}
 where
  config' = Config.Config Nothing Nothing Nothing workspaces
  providerConfig =
    Config.OIDCProviderConfig
      { opIssuerURL = "https://issuer.example/unused"
      , opClientID = "test-client"
      , opClientSecret = "placeholder-client-secret"
      , opAppPublicURL = "http://localhost/"
      , opUserClaim = Nothing
      , opEnforceAuth = True
      , opName = "test-provider"
      }
  providerConfiguration =
    O.Configuration
      { O.issuer = "https://issuer.example/unused"
      , O.authorizationEndpoint = "https://issuer.example/unused/auth"
      , O.tokenEndpoint = "https://issuer.example/unused/token"
      , O.userinfoEndpoint = Nothing
      , O.revocationEndpoint = Nothing
      , O.jwksUri = "https://issuer.example/unused/jwks"
      , O.responseTypesSupported = ["code"]
      , O.subjectTypesSupported = ["public"]
      , O.idTokenSigningAlgValuesSupported = []
      , O.scopesSupported = Nothing
      , O.tokenEndpointAuthMethodsSupported = Nothing
      , O.claimsSupported = Nothing
      }

withAuthorSearchApi :: AppEnv -> (HTTP.Manager -> IO ()) -> IO ()
withAuthorSearchApi appEnv testCb = bracket (pure appEnv) cleanIndex runTest
 where
  runTest env = runAppEnv env $ do
    conf <- Config.csConfig <$> liftIO env.config
    let indexes = Config.getWorkspaces conf
        cookieCfg = defaultCookieSettings
        jwtCfg = env.aOIDC.localJWTSettings
        cfg = jwtCfg :. cookieCfg :. EmptyContext
    traverse_ (\index -> dieOnEsError $ runEmptyQueryM index I.ensureIndex) indexes
    dieOnEsError $ do
      seedCachedAuthors alphaWorkspaceName alphaAuthorCount
      seedCachedAuthors betaWorkspaceName betaAuthorCount
    unsafeEff $ \es ->
      let app = Effectful.Servant.hoistEff @RootAPI es cfg (rootServer cookieCfg)
       in withMockedManager (dropApiPrefix app) testCb

  seedCachedAuthors workspaceName count = do
    let bhIndex = tenantIndexName (hardcodedIndexName workspaceName)
    for_ [1 .. count] $ \n -> do
      let muid = "cached-author-" <> show (n :: Int)
      indexed <- esIndexDocument bhIndex BH.defaultIndexDocumentSettings (cachedAuthor muid) (BH.DocId muid)
      case indexed of
        Left err -> error $ "failed to store cached author: " <> show err
        Right _ -> pure ()
    refreshed <- esRefreshIndex bhIndex
    case refreshed of
      Left err -> error $ "failed to refresh author index: " <> show err
      Right _ -> pure ()

  cachedAuthor muid = CachedAuthor {caType = ECachedAuthor, caCachedAuthorMuid = from muid}

  dropApiPrefix app' req =
    app'
      req
        { rawPathInfo = BS.drop (BS.length "/api/2/") (rawPathInfo req)
        , pathInfo = drop 2 (pathInfo req)
        }

  cleanIndex env = runAppEnv env $ do
    conf <- Config.csConfig <$> getReloadConfig
    traverse_ (\index -> runEmptyQueryM index I.removeIndex) (Config.getWorkspaces conf)

monocleApiTests :: TestTree
monocleApiTests =
  testGroup
    "Monocle.Api.Server"
    [ testCase "Test getGroups and getGroupMembers" testGetGroups
    , testCase "Test crawler MDs refreshed after config reload" testReloadedConfig
    , testCase "Test get metrics" testGetMetrics
    , testCase "Test get info metric" testGetInfoMetric
    , testCase "Test Auth Magic Token endpoint" testAuthMagicTokenEndpoint
    , testCase "Author search does not disclose cached author counts without login" testAuthorSearchCountHiddenWhenLoginRequired
    ]
 where
  testAuthMagicTokenEndpoint :: Assertion
  testAuthMagicTokenEndpoint = do
    let appEnv = mkAppEnv $ Config.mkTenant $ hardcodedIndexName "ws"
    let adminToken = "test"
    setEnv "MONOCLE_ADMIN_TOKEN" adminToken
    withTestApi appEnv $ \client -> do
      resp <- authGetMagicJwt client $ GetMagicJwtRequest $ from adminToken
      case resp of
        GetMagicJwtResponse (Just (GetMagicJwtResponseResultJwt jwt)) -> do
          let authClient = client {tokenM = Just $ from jwt}
          resp' <- authWhoAmi authClient $ WhoAmiRequest ""
          case resp' of
            WhoAmiResponse (Just (WhoAmiResponseResultUid au)) ->
              assertEqual
                "Assert expected WhoAmI response"
                "AUser {aMuidMap = fromList [], aDefaultMuid = \"bot\", aAuthUntil = -1}"
                au
            _ -> error "Unexpected WhoAmI Response"
        _ -> error "Unexpected GetMagicJWT reponse"

  testGetGroups :: Assertion
  testGetGroups = do
    let appEnv =
          mkAppEnv
            $ (Config.mkTenant $ hardcodedIndexName "ws")
              { Config.idents =
                  Just
                    [ Config.Ident [] (Just ["grp1", "grp2"]) "John"
                    , Config.Ident [] (Just ["grp2", "grp3"]) "Jane"
                    ]
              }
    withTestApi appEnv $ \client ->
      do
        GetGroupsResponse {..} <- configGetGroups client $ GetGroupsRequest "ws"
        assertEqual
          "Validate getGroups"
          ( V.fromList
              [ GroupDefinition "grp1" 1
              , GroupDefinition "grp2" 2
              , GroupDefinition "grp3" 1
              ]
          )
          getGroupsResponseItems
        GetGroupMembersResponse {..} <- configGetGroupMembers client $ GetGroupMembersRequest "ws" "grp2"
        assertEqual "Validate getGroupMembers" (V.fromList ["Jane", "John"]) getGroupMembersResponseMembers
    assertEqual "Validate getGroups and getGroupMembers" True True

  testReloadedConfig :: Assertion
  testReloadedConfig = do
    reloadedRef <- newTVarIO False
    let appEnv =
          mkAppEnvWithSideEffect
            (Config.Config Nothing Nothing Nothing [makeFakeWS wsName1 ["opendev/neutron"]])
            ( Config.Config
                Nothing
                Nothing
                Nothing
                [ makeFakeWS wsName1 ["opendev/neutron", "opendev/nova"]
                , makeFakeWS wsName2 ["opendev/swift"]
                ]
            )
            reloadedRef
    withTestApi appEnv $ \client ->
      do
        -- Run a commitInfo and expect an Entity
        resp1 <- crawlerCommitInfo client $ mkReq wsName1 0
        unless (isEntityNeutron resp1) $ error "Expected entity name 'openstack/neutron'"
        -- Run a commitInfo (with an offset) on first workspace and expect noEntity
        resp2 <- crawlerCommitInfo client $ mkReq wsName1 1
        unless (isNoEntity resp2) $ error "Expected noEntity response"
        -- Also perform the Req on an unknown workspace (and expect failure)
        resp3 <- crawlerCommitInfo client $ mkReq wsName2 0
        unless (isUnknownIndex resp3) $ error "Expected UnknownIndex response"

        -- Now set: config has been reloaded and serve the alternate config
        atomically $ writeTVar reloadedRef True
        -- Run two commitInfo requests (and expect different resp
        -- as the new config as been handled and crawler MD has been refreshed)
        resp1' <- crawlerCommitInfo client $ mkReq wsName1 0
        resp2' <- crawlerCommitInfo client $ mkReq wsName1 1
        when (resp1' == resp2') $ error "Expected different response"
        when (isNoEntity resp2') $ error "Expected an Entity"
        -- Also verify that the new workspace was initilized
        resp3' <- crawlerCommitInfo client $ mkReq wsName2 0
        unless (isEntitySwift resp3') $ error "Expected entity named 'openstack/swift'"
    assertEqual "Crawler MD reload when config change" True True
   where
    isUnknownIndex UnknownIndexResp = True
    isUnknownIndex _ = False
    isNoEntity NoEntity = True
    isNoEntity _ = False
    isEntitySwift (NamedEntity "opendev/swift") = True
    isEntitySwift _ = False
    isEntityNeutron (NamedEntity "opendev/neutron") = True
    isEntityNeutron _ = False
    mkReq wsName offset =
      let commitInfoRequestIndex = from wsName
          commitInfoRequestCrawler = from crawlerName
          commitInfoRequestEntity = toPBEnum CrawlerPB.EntityTypeENTITY_TYPE_PROJECT
          commitInfoRequestOffset = offset
       in CommitInfoRequest {..}
    makeFakeWS wsName repositories =
      (mkConfig wsName)
        { Config.crawlers_api_key = Just "secret"
        , Config.crawlers =
            [ let name = crawlerName
                  update_since = "2000-01-01"
                  provider =
                    Config.GerritProvider
                      ( Config.Gerrit
                          { gerrit_login = Nothing
                          , gerrit_password = Nothing
                          , gerrit_prefix = Nothing
                          , gerrit_repositories = Just repositories
                          , gerrit_url = "https://fake.url"
                          }
                      )
               in Config.Crawler {..}
            ]
        }
    wsName1 = hardcodedIndexName "ws1"
    wsName2 = hardcodedIndexName "ws2"
    crawlerName = "testy"

monocleBackendQueriesTests :: TestTree
monocleBackendQueriesTests =
  testGroup
    "Monocle.Backend.Queries"
    [ testCase "Index changes" testIndexChanges
    , testCase "Index events" testIndexEvents
    , testCase "Test achievement" testAchievements
    , testCase "Test reposSummary" testReposSummary
    , testCase "Test top authors" testTopAuthors
    , testCase "Test changes top" testGetChangesTops
    , testCase "Test authors peers strength" testGetAuthorsPeersStrength
    , testCase "Test lifecycleStats" testLifecycleStats
    , testCase "Test newContributors" testGetNewContributors
    , testCase "Test getActivityStats" testGetActivityStats
    , testCase "Test getAllAuthorsMuid" testGetAllAuthorsMuid
    , testCase "Test authors cache" testAuthorCache
    , testCase
        "Index ProjectCrawlerMetadata"
        testProjectCrawlerMetadata
    , testCase
        "Index OrganizationCrawlerMetadata"
        testOrganizationCrawlerMetadata
    , testCase
        "Index TaskDataCrawlerMetadata"
        testTaskDataCrawlerMetadata
    , testCase "Test suggestions" testGetSuggestions
    , testCase "Test taskData add" testTaskDataAdd
    , testCase "Test taskData adoption" testTaskDataAdoption
    , testCase "Test Janitor wipe crawler" testJanitorWipeCrawler
    , testCase "Test Janitor update idents" testJanitorUpdateIdents
    , testCase "Test Config Index initialization" testEnsureConfig
    , testCase "Test Config Upgrade to version 1" testUpgradeConfigV1
    , testCase "Test Config Upgrade to version 3" testUpgradeConfigV3
    , testCase "Test Config Upgrade to version 4" testUpgradeConfigV4
    ]

monocleSearchLanguage :: TestTree
monocleSearchLanguage =
  testGroup
    "Monocle.Search"
    [ testCase
        "Lexer basic"
        (lexMatch "state:open" [L.Literal "state", L.Equal, L.Literal "open"])
    , testCase
        "Parser basic"
        (parseMatch "state:open" (S.EqExpr "state" "open"))
    , testCase
        "Lexer paren"
        ( lexMatch
            "(a>42 or a:0 ) and b:d"
            [ L.OpenParenthesis
            , L.Literal "a"
            , L.Greater
            , L.Literal "42"
            , L.Or
            , L.Literal "a"
            , L.Equal
            , L.Literal "0"
            , L.CloseParenthesis
            , L.And
            , L.Literal "b"
            , L.Equal
            , L.Literal "d"
            ]
        )
    , testCase
        "Lexer quoted"
        (lexMatch "field:\"A value\"" [L.Literal "field", L.Equal, L.Literal "A value"])
    , testCase
        "Lexer unicode"
        (lexMatch "not field:λr🌈bow" [L.Not, L.Literal "field", L.Equal, L.Literal "λr🌈bow"])
    , testCase
        "Lexer quoted unicode"
        (lexMatch "\"Zuul ▲ user\"" [L.Literal "Zuul ▲ user"])
    , testCase
        "Lexer does not escape"
        (lexMatch "\"test\\\"" [L.Literal "test\\"])
    , testCase
        "Error basic"
        (errMatch "a" 1 "Expected operator (`:`, `>`, ...)")
    , testCase
        "Error simple"
        (errMatch "a:" 2 "Expected value")
    , testCase
        "Error typo"
        (errMatch "a:42 nor b:23" 5 "Unexpected token")
    , testCase
        "Error missing right expr"
        (errMatch "a:41 or" 7 "Expected expression")
    , testCase
        "Error not expr"
        (errMatch "a:41 not" 8 "Expected expression")
    , testCase
        "Error space"
        (errMatch "a: b" 2 "Expected field value (spaces are not allowed after operator)")
    , testCase
        "Error ("
        (errMatch "(a:42" 5 "Expected closing paren `)`")
    , testCase
        "Error ("
        (errMatch "a:42)" 5 "Missing opening paren `(`")
    , testCase
        "Error field"
        (errMatch "bad:cofee" 0 "Unknown field: bad")
    , testCase
        "Error value"
        (errMatch "from:hier" 0 "Invalid date: hier")
    , testCase
        "Parser paren"
        ( parseMatch
            "(a>42 or a:0) and b:d"
            (S.AndExpr (S.OrExpr (S.GtExpr "a" "42") (S.EqExpr "a" "0")) (S.EqExpr "b" "d"))
        )
    , testCase
        "Parser aliases"
        ( parseMatch'
            [("sprint42", S.GtExpr "date" "2021-07-01")]
            "status:open sprint42"
            (S.AndExpr (S.EqExpr "status" "open") (S.GtExpr "date" "2021-07-01"))
        )
    , testCase
        "Parser implicit and"
        ( parseMatch
            "state:open author:foo"
            (S.AndExpr (S.EqExpr "state" "open") (S.EqExpr "author" "foo"))
        )
    , testCase
        "Query date"
        ( queryMatch
            "updated_at>2021-05-27"
            "{\"range\":{\"updated_at\":{\"boost\":1,\"gt\":\"2021-05-27T00:00:00Z\"}}}"
        )
    , testCase
        "Query number"
        ( queryMatch
            "task.score>200"
            "{\"range\":{\"tasks_data.score\":{\"boost\":1,\"gt\":200}}}"
        )
    , testCase
        "Query boolean"
        ( queryMatch
            "not state:self_merged"
            "{\"bool\":{\"must_not\":[{\"term\":{\"self_merged\":{\"value\":\"true\"}}}]}}"
        )
    , testCase
        "Query regex"
        ( queryMatch
            "repo:openstack/.*nova.*"
            "{\"regexp\":{\"repository_fullname\":{\"flags\":\"ALL\",\"value\":\"openstack/.*nova.*\"}}}"
        )
    , testCase
        "Query state"
        ( queryMatch
            "state:abandoned"
            "{\"term\":{\"state\":{\"value\":\"CLOSED\"}}}"
        )
    , testCase
        "Query draft state"
        ( queryMatch
            "state:draft"
            "{\"term\":{\"draft\":{\"value\":\"true\"}}}"
        )
    , testCase
        "Query date"
        ( queryMatch
            "updated_at>2021 and updated_at<2021-05"
            "{\"bool\":{\"must\":[{\"range\":{\"updated_at\":{\"boost\":1,\"gt\":\"2021-01-01T00:00:00Z\"}}},{\"range\":{\"updated_at\":{\"boost\":1,\"lt\":\"2021-05-01T00:00:00Z\"}}}]}}"
        )
    , testCase
        "Query relative date"
        ( queryMatch
            "updated_at>now-3weeks"
            "{\"range\":{\"updated_at\":{\"boost\":1,\"gt\":\"2021-05-10T00:00:00Z\"}}}"
        )
    , testCase
        "Query from field"
        ( queryMatch
            "from:now-3weeks"
            "{\"range\":{\"created_at\":{\"boost\":1,\"gt\":\"2021-05-10T00:00:00Z\"}}}"
        )
    , testCase
        "Query from flavor"
        ( queryMatchFlavor
            (Q.QueryFlavor Q.Author Q.UpdatedAt)
            "from:now-3weeks"
            "{\"range\":{\"updated_at\":{\"boost\":1,\"gt\":\"2021-05-10T00:00:00Z\"}}}"
        )
    , testCase
        "Query from to field"
        ( queryMatch
            "from:now-3weeks to:now"
            "{\"bool\":{\"must\":[{\"range\":{\"created_at\":{\"boost\":1,\"gt\":\"2021-05-10T00:00:00Z\"}}},{\"range\":{\"created_at\":{\"boost\":1,\"lt\":\"2021-05-31T00:00:00Z\"}}}]}}"
        )
    , testCase
        "Query tag field"
        ( queryMatch
            "tag:bug"
            "{\"term\":{\"labels\":{\"value\":\"bug\"}}}"
        )
    , testCase
        "Query ttm field"
        ( queryMatch
            "ttm>3600"
            "{\"range\":{\"duration\":{\"boost\":1,\"gt\":3600}}}"
        )
    , testCase
        "Query file field"
        ( queryMatch
            "file:tests/*"
            "{\"regexp\":{\"changed_files.path\":{\"flags\":\"ALL\",\"value\":\"tests/*\"}}}"
        )
    , testCase
        "Query project"
        ( queryMatch
            "project:zuul"
            "{\"bool\":{\"must\":[{\"regexp\":{\"repository_fullname\":{\"flags\":\"ALL\",\"value\":\"zuul/.*\"}}},{\"regexp\":{\"target_branch\":{\"flags\":\"ALL\",\"value\":\"master\"}}},{\"regexp\":{\"changed_files.path\":{\"flags\":\"ALL\",\"value\":\"tests/.*\"}}}]}}"
        )
    , testCase
        "Query author"
        ( queryMatchFlavor
            (Q.QueryFlavor Q.Author Q.UpdatedAt)
            "author:alice"
            "{\"regexp\":{\"author.muid\":{\"flags\":\"ALL\",\"value\":\"alice\"}}}"
        )
    , testCase
        "Query on author"
        ( queryMatchFlavor
            (Q.QueryFlavor Q.OnAuthor Q.UpdatedAt)
            "author:alice"
            "{\"regexp\":{\"on_author.muid\":{\"flags\":\"ALL\",\"value\":\"alice\"}}}"
        )
    , testCase
        "Query multi-or"
        ( queryMatch
            "task.score:1 (task.score:2 or task.score:3 or task.score:4) task.score:5 task.score:6"
            "{\"bool\":{\"must\":[{\"term\":{\"tasks_data.score\":{\"value\":\"1\"}}},{\"bool\":{\"should\":[{\"term\":{\"tasks_data.score\":{\"value\":\"2\"}}},{\"term\":{\"tasks_data.score\":{\"value\":\"3\"}}},{\"term\":{\"tasks_data.score\":{\"value\":\"4\"}}}]}},{\"term\":{\"tasks_data.score\":{\"value\":\"5\"}}},{\"term\":{\"tasks_data.score\":{\"value\":\"6\"}}}]}}"
        )
    , testCase
        "Query default bound"
        (queryMatchBound "state:open" (threeWeek, now))
    , testCase
        "Query lower bound"
        (queryMatchBound "updated_at>2021-01-01" (d "2021-01-01", now))
    , testCase
        "Query max bound"
        (queryMatchBound "updated_at<2021-01-01" (d "2020-12-11", d "2021-01-01"))
    , testCase
        "Query both bounds"
        (queryMatchBound "created_at<2020-08-01 and updated_at>2020-06-01" (d "2020-06-01", d "2020-08-01"))
    , testCase
        "Query silly bounds"
        (queryMatchBound "created_at<2020-01-01 and updated_at>2021-01-01" (d "2021-01-01", d "2020-01-01"))
    , testCase
        "Query multi bounds"
        ( queryMatchBound
            "created_at>2000 and created_at>2001 and created_at<2010 and created_at<2011"
            (d "2001-01-01", d "2010-01-01")
        )
    , testCase "QueryM withFlavor" testWithFlavor
    , testCase "QueryM combinator" testSimpleQueryM
    , testCase "QueryM ensureMinBound" testEnsureMinBound
    , testCase "QueryM dropDate" testDropDate
    , testCase "QueryM dropAuthor" testDropAuthor
    ]
 where
  mkQueryM code action = runEff $ runMonoQueryConfig (mkCodeQuery code) action
  testWithFlavor :: Assertion
  testWithFlavor = mkQueryM "from:2021" do
    withFlavor (Q.QueryFlavor Q.Author Q.OnCreatedAndCreated) do
      q <- prettyQuery
      let expected = "{\"bool\":{\"filter\":[{\"range\":{\"created_at\":{\"boost\":1,\"gt\":\"2021-01-01T00:00:00Z\"}}},{\"range\":{\"on_created_at\":{\"boost\":1,\"gt\":\"2021-01-01T00:00:00Z\"}}}]}}"
      liftIO $ assertEqual "OnCreatedAndCreated range flavor" (Just expected) q
      withFlavor (Q.QueryFlavor Q.Author Q.UpdatedAt) do
        q' <- prettyQuery
        let expected' = "{\"range\":{\"updated_at\":{\"boost\":1,\"gt\":\"2021-01-01T00:00:00Z\"}}}"
        liftIO $ assertEqual "range flavor reset" (Just expected') q'

  testSimpleQueryM :: Assertion
  testSimpleQueryM = mkQueryM "author:alice" do
    q <- prettyQuery
    liftIO $ assertEqual "simple queryM work" (Just "{\"regexp\":{\"author.muid\":{\"flags\":\"ALL\",\"value\":\"alice\"}}}") q
    dropQuery do
      emptyQ <- prettyQuery
      liftIO $ assertEqual "dropQuery work" Nothing emptyQ
      withModified (const $ Just (S.EqExpr "author" "bob")) do
        newQ <- prettyQuery
        liftIO $ assertEqual "withModified work" (Just "{\"regexp\":{\"author.muid\":{\"flags\":\"ALL\",\"value\":\"bob\"}}}") newQ

  testEnsureMinBound :: Assertion
  testEnsureMinBound = do
    runEff $ runEmptyQueryM testTenant do
      withQuery (Q.ensureMinBound $ mkCodeQuery "author:alice") do
        got <- prettyQuery
        let expected = "{\"bool\":{\"must\":[{\"range\":{\"created_at\":{\"boost\":1,\"gt\":\"2021-05-10T00:00:00Z\"}}},{\"regexp\":{\"author.muid\":{\"flags\":\"ALL\",\"value\":\"alice\"}}}]}}"
        liftIO $ assertEqual "bound ensured with query" (Just expected) got
      withQuery (Q.ensureMinBound $ mkCodeQuery "") do
        got <- prettyQuery
        let expected = "{\"range\":{\"created_at\":{\"boost\":1,\"gt\":\"2021-05-10T00:00:00Z\"}}}"
        liftIO $ assertEqual "match ensured without query" (Just expected) got

  testDropDate :: Assertion
  testDropDate = mkQueryM "from:2020 repo:zuul" do
    got <- prettyQuery
    let expected = "{\"bool\":{\"must\":[{\"range\":{\"created_at\":{\"boost\":1,\"gt\":\"2020-01-01T00:00:00Z\"}}},{\"regexp\":{\"repository_fullname\":{\"flags\":\"ALL\",\"value\":\"zuul\"}}}]}}"
    liftIO $ assertEqual "match" (Just expected) got
    withModified Q.dropDate do
      newQ <- prettyQuery
      liftIO $ assertEqual "drop date worked" (Just "{\"regexp\":{\"repository_fullname\":{\"flags\":\"ALL\",\"value\":\"zuul\"}}}") newQ

  testDropAuthor :: Assertion
  testDropAuthor = mkQueryM "repo:zuul author:john" do
    got <- prettyQuery
    let expected = "{\"bool\":{\"must\":[{\"regexp\":{\"repository_fullname\":{\"flags\":\"ALL\",\"value\":\"zuul\"}}},{\"regexp\":{\"author.muid\":{\"flags\":\"ALL\",\"value\":\"john\"}}}]}}"
    liftIO $ assertEqual "match" (Just expected) got
    withModified Q.dropAuthor do
      newQ <- prettyQuery
      liftIO $ assertEqual "drop date worked" (Just "{\"regexp\":{\"repository_fullname\":{\"flags\":\"ALL\",\"value\":\"zuul\"}}}") newQ

  -- Get pretty query
  prettyQuery :: MonoQuery :> es => Eff es (Maybe LByteString)
  prettyQuery = fmap encodePretty <$> getQueryBH

  -- Create a Query object
  mkQuery' code = P.parse [] code >>= Q.queryWithMods now mempty testTenant
  mkCodeQuery code = case mkQuery' code of
    Left e -> error $ show e
    Right q -> q

  errMatch :: Text -> Int -> Text -> Assertion
  errMatch code pos msg = case mkQuery' code of
    Left e -> assertEqual "error matched" (S.ParseError msg pos) e
    Right _ -> error $ "Query didn't failed: " <> show code

  d :: String -> UTCTime
  d date = fromMaybe (error "nop") (readMaybe $ date <> " 00:00:00 Z")
  threeWeek = [utctime|2021-05-10 00:00:00|]
  now = [utctime|2021-05-31 00:00:00|]
  lexMatch code tokens = assertEqual "match" (Right tokens) (fmap L.token <$> L.lex code)
  parseMatch = parseMatch' []
  parseMatch' aliases code expr =
    assertEqual "match" (Right (Just expr)) (P.parse aliases code)
  queryDoMatch = queryDoMatch' []
  queryDoMatch' aliases field code query =
    assertEqual
      "match"
      (Right query)
      ((P.parse aliases code >>= Q.queryWithMods now mempty testTenant) <&> field)
  headS = \case
    [x] -> x
    _ -> error "Not a list"
  queryGet flavor query = Q.queryGet query id flavor
  queryMatch = queryDoMatch' [] (encodePretty . headS . queryGet Nothing)
  queryMatchFlavor flavor = queryDoMatch' [] (encodePretty . headS . queryGet (Just flavor))
  queryMatchBound = queryDoMatch Q.queryBounds
  testTenant =
    Config.Index
      { Config.name = hardcodedIndexName "test"
      , Config.projects = Just [testProjects]
      , Config.search_aliases =
          Just
            [ let name = "sprint42"
                  alias = "from:2021-01-01 to:2021-01-21"
               in Config.SearchAlias {..}
            ]
      , Config.crawlers = []
      , Config.crawlers_api_key = Nothing
      , Config.idents = Nothing
      }
  testProjects =
    let br = Just "master"
        fr = Just "tests/.*"
        rr = Just "zuul/.*"
     in Config.Project br fr "zuul" rr

monocleConfig :: TestTree
monocleConfig =
  testGroup
    "Monocle.Api.Config"
    [ testConfigLoad
    , testGetTenantGroups
    , testGetIdentByAlias
    ]
 where
  createIdent :: Text -> [Text] -> [Text] -> Config.Ident
  createIdent ident aliases groups' =
    let groups = Just groups' in Config.Ident {..}

  testConfigLoad = testCase "Decode config" do
    conf <- Config.loadConfig "./test/data/config.yaml"
    assertEqual "config is loaded" 1 (length $ conf & Config.workspaces)

  testGetTenantGroups = testCase "Validate getTenantGroups" do
    let identA = createIdent "alice" [] ["core", "ptl"]
        identB = createIdent "bob" [] ["core"]
        tenant = (Config.mkTenant $ hardcodedIndexName "test") {Config.idents = Just [identA, identB]}
    assertEqual
      "Ensure groups and members"
      [("core", ["bob", "alice"]), ("ptl", ["alice"])]
      (Config.getTenantGroups tenant)

  testGetIdentByAlias = testCase "Validate getIdentByAliases" do
    let identA = createIdent "alice" ["opendev.org/Alice Doe/12345", "github.com/alice89"] ["cores", "devs"]
        identB = createIdent "bob" [] []
        tenant = (Config.mkTenant $ hardcodedIndexName "test") {Config.idents = Just [identA, identB]}
    assertEqual
      "Ensure found alice as ident"
      (Just ("alice", ["cores", "devs"]))
      $ Config.getIdentByAlias tenant "github.com/alice89"
    assertEqual
      "Ensure found no ident"
      Nothing
      $ Config.getIdentByAlias tenant "github.com/ghost"
