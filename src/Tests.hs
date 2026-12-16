-- | The integrations tests entry point.
module Tests (main) where

import Control.Concurrent (forkIO)
import Data.Aeson qualified as Aeson
import Data.Aeson.Key qualified as AesonKey
import Data.Aeson.KeyMap qualified as AesonKeyMap
import Data.ByteString qualified as BS
import Data.ByteString.Builder qualified as Builder
import Data.ByteString.Lazy qualified as LBS
import Data.Text qualified as T
import Data.Vector qualified as V
import Lentille.Bugzilla.Spec
import Lentille.JiraSpec (jiraClientTests)
import Macroscope.Test (monocleMacroscopeTests)
import Monocle.Api.Jwt (OIDCEnv, initOIDCEnv)
import Monocle.Api.Test (mkAppEnv, withTestApi, withTestApplication)
import Monocle.Backend.Test
import Monocle.Client (MonocleClient (tokenM))
import Monocle.Client.Api (authGetMagicJwt, authWhoAmi, configGetGroupMembers, configGetGroups, crawlerCommitInfo)
import Monocle.Config qualified as Config
import Monocle.Env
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
import Proto3.Suite (Enumerated (Enumerated, enumerated))
import Servant.Auth.Server (defaultJWTSettings, generateKey)
import Test.Tasty
import Test.Tasty.HUnit

import Monocle.Effects
import Network.HTTP.Types (
  RequestHeaders,
  hAccept,
  hAuthorization,
  hContentType,
  status200,
  statusCode,
 )
import Network.Socket (
  Family (AF_INET),
  SockAddr (SockAddrInet),
  SocketType (Stream),
  bind,
  defaultProtocol,
  listen,
  setSocketOption,
  socket,
 )
import Network.Socket qualified as Socket
import Network.Wai (
  Application,
  RequestBodyLength (KnownLength),
  defaultRequest,
  pathInfo,
  rawPathInfo,
  requestBodyLength,
  requestHeaders,
  requestMethod,
  responseLBS,
  responseToStream,
  setRequestBodyChunks,
 )
import Network.Wai.Handler.Warp (defaultSettings, runSettingsSocket, setHost)
import Network.Wai.Internal (ResponseReceived (ResponseReceived))
import Proto3.Suite.JSONPB qualified as JSONPB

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
          , crawlStatusAuthTests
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

monocleApiTests :: TestTree
monocleApiTests =
  testGroup
    "Monocle.Api.Server"
    [ testCase "Test getGroups and getGroupMembers" testGetGroups
    , testCase "Test crawler MDs refreshed after config reload" testReloadedConfig
    , testCase "Test get metrics" testGetMetrics
    , testCase "Test get info metric" testGetInfoMetric
    , testCase "Test Auth Magic Token endpoint" testAuthMagicTokenEndpoint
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

-- | Names configured on crawlers. Search and get_projects do not publish them:
-- projects is empty, and no change documents are indexed.
configuredCrawlerTargets :: [Text]
configuredCrawlerTargets =
  [ "hidden-org"
  , "private-repo-alpha"
  , "private-repo-beta"
  , "hidden-user-login"
  , "other-org"
  , "other-private-repo"
  ]

-- Placeholders stand in for the workspace crawler API keys. They are not real credentials.
placeholderKeyHidden :: Text
placeholderKeyHidden = "placeholder-crawler-key-hidden"

placeholderKeyOther :: Text
placeholderKeyOther = "placeholder-crawler-key-other"

crawlStatusAuthTests :: TestTree
crawlStatusAuthTests =
  testGroup
    "Crawl status authentication"
    [ testCase "anonymous crawl status hides configured crawler targets"
        $ assertCrawlStatusHidesTargets Nothing
    , testCase "crawl status stays hidden when login is enforced" $ do
        oidcEnv <- startEnforceAuthOIDC
        assertCrawlStatusHidesTargets (Just oidcEnv)
    ]

assertCrawlStatusHidesTargets :: Maybe OIDCEnv -> Assertion
assertCrawlStatusHidesTargets oidcEnvM = do
  appEnv <- mkCrawlAppEnv oidcEnvM [hiddenWorkspace, otherWorkspace]
  withTestApplication (pure appEnv) $ \app _client -> do
    when (isJust oidcEnvM) $ do
      (code, body) <- postApp app "/api/2/get_workspaces" "{\"void\":\"\"}" []
      assertNoConfiguredNames "get_workspaces without a login" body
      -- Login enforcement for the rest of the API must not be a successful listing.
      assertBool "get_workspaces without a login returned the workspace list"
        $ code
        /= 200
        || not (T.isInfixOf "ws-hidden" (lbsText body))
    for_ commitInfoPaths $ \path ->
      for_ entityProbes $ \(entityType, crawlerName) -> do
        let unknown =
              Probe
                path
                "missing-workspace"
                crawlerName
                entityType
                0
                Nothing
            unknownCrawler =
              Probe
                path
                "ws-hidden"
                "not-a-crawler"
                entityType
                0
                Nothing
            realOffsets =
              [ Probe path "ws-hidden" crawlerName entityType offset Nothing
              | offset <- [0, 1]
              ]
            wrongWorkspaceKey =
              Probe
                path
                "ws-hidden"
                crawlerName
                entityType
                0
                (Just placeholderKeyOther)
        observed <- traverse (runProbe app) (unknown : unknownCrawler : wrongWorkspaceKey : realOffsets)
        traverse_ (assertProbeSilent path) observed
        let fingerprints = fmap probeFingerprint observed
            label =
              "crawl status responses must not distinguish unknown workspace, unknown crawler, bad key, and a real pair on "
                <> show path
                <> " "
                <> show entityType
        case fingerprints of
          (expected : rest) -> traverse_ (assertEqual label expected) rest
          [] -> assertFailure label
 where
  commitInfoPaths = ["/api/2/crawler/get_commit_info" :: ByteString, "/crawler/get_commit_info"]
  entityProbes =
    [ (CrawlerPB.EntityTypeENTITY_TYPE_PROJECT, "gh-projects" :: Text)
    , (CrawlerPB.EntityTypeENTITY_TYPE_ORGANIZATION, "gh-projects")
    , (CrawlerPB.EntityTypeENTITY_TYPE_TASK_DATA, "gh-projects")
    , (CrawlerPB.EntityTypeENTITY_TYPE_USER, "gh-users")
    ]
  assertProbeSilent path probe = do
    assertNoConfiguredNames (show path <> " " <> show probe.probeEntity <> " offset " <> show probe.probeOffset) probe.probeBody
    -- A credential for the other workspace must not reveal this workspace.
    when (isJust probe.probeKey)
      $ assertNoConfiguredNames "credential for another workspace" probe.probeBody

data ProbeResult = ProbeResult
  { probeEntity :: CrawlerPB.EntityType
  , probeOffset :: Word32
  , probeKey :: Maybe Text
  , probeBody :: LBS.ByteString
  , probeCode :: Int
  , probeIndex :: Text
  , probeCrawler :: Text
  }

runProbe :: Application -> Probe -> IO ProbeResult
runProbe app Probe {..} = do
  let req =
        let commitInfoRequestIndex = from probeIndex
            commitInfoRequestCrawler = from probeCrawler
            commitInfoRequestEntity = toPBEnum probeEntity
            commitInfoRequestOffset = probeOffset
         in CommitInfoRequest {..}
      body = addJsonField "apikey" probeKey $ JSONPB.encode JSONPB.jsonPBOptions req
      headers = foldMap (\key -> [(hAuthorization, "Bearer " <> encodeUtf8 key)]) probeKey
  (probeCode, probeBody) <- postApp app probePath body headers
  pure ProbeResult {..}

probeFingerprint :: ProbeResult -> (Int, Text)
probeFingerprint ProbeResult {..} =
  let echoes =
        [ probeIndex
        , probeCrawler
        , show probeOffset
        ]
          <> toList probeKey
          <> [placeholderKeyHidden, placeholderKeyOther]
      text = foldl' (\acc echo -> T.replace echo "" acc) (lbsText probeBody) echoes
   in (probeCode, text)

data Probe = Probe
  { probePath :: ByteString
  , probeIndex :: Text
  , probeCrawler :: Text
  , probeEntity :: CrawlerPB.EntityType
  , probeOffset :: Word32
  , probeKey :: Maybe Text
  }

assertNoConfiguredNames :: String -> LBS.ByteString -> Assertion
assertNoConfiguredNames label body =
  for_ configuredCrawlerTargets $ \name ->
    assertBool (label <> " disclosed configured crawler target " <> T.unpack name)
      $ not (T.isInfixOf name (lbsText body))

lbsText :: LBS.ByteString -> Text
lbsText = decodeUtf8 . LBS.toStrict

addJsonField :: Text -> Maybe Text -> LBS.ByteString -> LBS.ByteString
addJsonField _ Nothing body = body
addJsonField field (Just value) body =
  case Aeson.eitherDecode body of
    Right (Aeson.Object obj) ->
      Aeson.encode $ Aeson.Object $ AesonKeyMap.insert (AesonKey.fromText field) (Aeson.String value) obj
    Right other -> error $ "commit-info JSON was not an object: " <> show other
    Left err -> error $ "commit-info JSON did not decode: " <> from err

postApp :: Application -> ByteString -> LBS.ByteString -> RequestHeaders -> IO (Int, LBS.ByteString)
postApp app path payload extraHeaders = do
  leftover <- newIORef (LBS.toStrict payload)
  done <- newEmptyMVar
  let pieces = filter (not . T.null) $ T.splitOn "/" (decodeUtf8 path)
      req =
        setRequestBodyChunks (atomicModifyIORef' leftover (\bs -> (mempty, bs)))
          $ defaultRequest
            { requestMethod = "POST"
            , rawPathInfo = path
            , pathInfo = pieces
            , requestHeaders =
                (hContentType, "application/json")
                  : (hAccept, "*/*")
                  : extraHeaders
            , requestBodyLength = KnownLength (fromIntegral (LBS.length payload))
            }
  void $ app req $ \resp -> do
    let (status, _headers, withBody) = responseToStream resp
    built <- withBody $ \streamingBody -> do
      builderRef <- newIORef mempty
      streamingBody (\chunk -> modifyIORef' builderRef (<> chunk)) (pure ())
      readIORef builderRef
    putMVar done (statusCode status, Builder.toLazyByteString built)
    pure ResponseReceived
  takeMVar done

hiddenWorkspace :: Config.Index
hiddenWorkspace =
  (Config.mkTenant $ hardcodedIndexName "ws-hidden")
    { Config.crawlers_api_key = Just placeholderKeyHidden
    , Config.crawlers = [projectCrawler, userCrawler]
    }

otherWorkspace :: Config.Index
otherWorkspace =
  (Config.mkTenant $ hardcodedIndexName "ws-other")
    { Config.crawlers_api_key = Just placeholderKeyOther
    , Config.crawlers = [otherCrawler]
    }

projectCrawler :: Config.Crawler
projectCrawler =
  let name = "gh-projects"
      update_since = "2020-01-01"
      github_url = Nothing
      github_token = Nothing
      github_organization = "hidden-org"
      github_repositories = Just ["private-repo-alpha", "private-repo-beta"]
      provider = Config.GithubProvider Config.Github {..}
   in Config.Crawler {..}

userCrawler :: Config.Crawler
userCrawler =
  let name = "gh-users"
      update_since = "2020-01-01"
      github_url = Nothing
      github_token = Nothing
      github_users = ["hidden-user-login"]
      provider = Config.GithubUserProvider Config.GithubUser {..}
   in Config.Crawler {..}

otherCrawler :: Config.Crawler
otherCrawler =
  let name = "gh-projects"
      update_since = "2020-01-01"
      github_url = Nothing
      github_token = Nothing
      github_organization = "other-org"
      github_repositories = Just ["other-private-repo"]
      provider = Config.GithubProvider Config.Github {..}
   in Config.Crawler {..}

mkCrawlAppEnv :: Maybe OIDCEnv -> [Config.Index] -> IO AppEnv
mkCrawlAppEnv oidcEnvM workspaces = do
  bhEnv <- mkEnv'
  let config' = Config.Config Nothing Nothing Nothing workspaces
  wsRef <- newMVar $ fmap (const Config.Ready) (Config.mkWorkspaceStatus config')
  jwk <- generateKey
  let aOIDC = OIDC oidcEnvM (defaultJWTSettings jwk)
      config = pure (Config.ConfigStatus False config' wsRef)
  pure AppEnv {..}

-- | Local OpenID discovery document so login enforcement can be turned on without a public IdP.
startEnforceAuthOIDC :: IO OIDCEnv
startEnforceAuthOIDC = do
  sock <- socket AF_INET Stream defaultProtocol
  setSocketOption sock Socket.ReuseAddr 1
  bind sock (SockAddrInet 0 (tupleToHostAddress (127, 0, 0, 1)))
  listen sock 8
  port <- Socket.socketPort sock
  let issuer = "http://127.0.0.1:" <> show (fromIntegral port :: Int) <> "/"
      discovery =
        Aeson.encode
          $ Aeson.object
            [ "issuer" Aeson..= issuer
            , "authorization_endpoint" Aeson..= (issuer <> "auth")
            , "token_endpoint" Aeson..= (issuer <> "token")
            , "userinfo_endpoint" Aeson..= (issuer <> "userinfo")
            , "jwks_uri" Aeson..= (issuer <> "jwks")
            , "response_types_supported" Aeson..= (["code"] :: [Text])
            , "subject_types_supported" Aeson..= (["public"] :: [Text])
            , "id_token_signing_alg_values_supported" Aeson..= (["RS256"] :: [Text])
            ]
      app req respond =
        let body
              | BS.isInfixOf "jwks" (rawPathInfo req) = "{\"keys\":[]}"
              | otherwise = discovery
         in respond $ responseLBS status200 [(hContentType, "application/json")] body
  void $ forkIO $ runSettingsSocket (setHost "127.0.0.1" defaultSettings) sock app
  initOIDCEnv
    Config.OIDCProviderConfig
      { opIssuerURL = issuer
      , opClientID = "placeholder-client"
      , opClientSecret = "placeholder-client-secret"
      , opAppPublicURL = "http://127.0.0.1/"
      , opUserClaim = Nothing
      , opEnforceAuth = True
      , opName = "test-oidc"
      }
 where
  tupleToHostAddress = Socket.tupleToHostAddress
