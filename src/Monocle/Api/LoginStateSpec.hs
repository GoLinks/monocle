{-# LANGUAGE OverloadedStrings #-}

-- | Security properties for OpenID login state.
--
-- These tests exercise the unauthenticated login route that
-- 'handleLogin' serves at both '/auth/login' and '/api/2/auth/login'.
-- They fail while every abandoned attempt is retained for the life of
-- the process, and pass once outstanding login state is bounded and an
-- oversized caller-supplied redirect URI is not kept.
module Monocle.Api.LoginStateSpec (monocleLoginStateTests) where

import Data.ByteString qualified as BS
import Data.Map.Strict qualified as Map
import Data.Text qualified as Text
import Effectful.Concurrent qualified as Concurrent
import Effectful.Error.Static qualified as Err
import Effectful.Fail qualified as Fail
import Effectful.Reader.Static qualified as Reader
import Effectful.Servant (hoistEff)
import Monocle.Api.Jwt (OIDCEnv (..))
import Monocle.Api.Server (handleLogin)
import Monocle.Api.Test (runAppEnv)
import Monocle.Config qualified as Config
import Monocle.Effects
import Monocle.Env
import Monocle.Main (RootAPI, rootServer)
import Monocle.Prelude
import Network.HTTP.Client qualified as HTTP
import Network.HTTP.Types.Status (statusCode)
import Network.Wai qualified as Wai
import Network.Wai.Internal (ResponseReceived (ResponseReceived))
import Servant (Context (..), ServerError (..))
import Servant.Auth.Server (defaultCookieSettings, defaultJWTSettings, generateKey)
import Test.Tasty
import Test.Tasty.HUnit
import Web.OIDC.Client qualified as O
import Web.OIDC.Client.Discovery.Provider qualified as OP

-- A burst this large is a single unauthenticated client opening logins
-- and walking away. Retaining a state entry per attempt is the leak.
burstSize :: Int
burstSize = 2048

-- Larger than any redirect a browser would send. The login handler must
-- not keep a copy of it in process memory.
oversizedRedirectLen :: Int
oversizedRedirectLen = 128 * 1024

monocleLoginStateTests :: TestTree
monocleLoginStateTests =
  testGroup
    "OpenID login state"
    [ testCase "abandoned OpenID logins do not accumulate in process memory" abandonedLoginsAreBounded
    , testCase "an oversized redirectUri is not retained as login state" oversizedRedirectIsNotRetained
    ]

-- | Build an OIDC env the way a configured instance holds one after
-- discovery: a real oidc-client 'OIDC' value and the production session
-- store. Discovery itself runs once at process start, not on each login.
mkTestOIDCEnv :: IO OIDCEnv
mkTestOIDCEnv = do
  manager <- HTTP.newManager HTTP.defaultManagerSettings
  sessionStoreStorage <- newMVar (Map.empty :: Map.Map O.State O.Nonce)
  let configuration =
        OP.Configuration
          { OP.issuer = "https://issuer.example.test/"
          , OP.authorizationEndpoint = "https://issuer.example.test/authorize"
          , OP.tokenEndpoint = "https://issuer.example.test/token"
          , OP.userinfoEndpoint = Nothing
          , OP.revocationEndpoint = Nothing
          , OP.jwksUri = "https://issuer.example.test/jwks"
          , OP.responseTypesSupported = ["code"]
          , OP.subjectTypesSupported = ["public"]
          , OP.idTokenSigningAlgValuesSupported = [OP.Unsupported "RS256"]
          , OP.scopesSupported = Just ["openid"]
          , OP.tokenEndpointAuthMethodsSupported = Nothing
          , OP.claimsSupported = Nothing
          }
      provider = OP.Provider configuration []
      redirectUri = "http://localhost/api/2/auth/cb"
      oidc =
        O.setCredentials "test-client" "placeholder-client-secret" redirectUri
          $ O.newOIDC provider
      providerConfig =
        Config.OIDCProviderConfig
          { Config.opIssuerURL = "https://issuer.example.test/"
          , Config.opClientID = "test-client"
          , Config.opClientSecret = "placeholder-client-secret"
          , Config.opAppPublicURL = "http://localhost/"
          , Config.opUserClaim = Nothing
          , Config.opEnforceAuth = False
          , Config.opName = "test"
          }
  pure OIDCEnv {..}

mkLoginAppEnv :: OIDCEnv -> IO AppEnv
mkLoginAppEnv oidcEnv = do
  bhEnv <- mkEnv'
  jwk <- generateKey
  let workspace = Config.mkTenant $ hardcodedIndexName "login-state"
      config' = Config.Config Nothing Nothing Nothing [workspace]
      ws = Config.mkWorkspaceStatus config'
  wsRef <- newMVar $ fmap (const Config.Ready) ws
  let aOIDC = OIDC (Just oidcEnv) (defaultJWTSettings jwk)
      config = pure (Config.ConfigStatus False config' wsRef)
  pure AppEnv {..}

-- Run the handler effect stack and keep the servant error. A redirect is
-- how 'handleLogin' reports success: it throws err302.
runLogin ::
  AppEnv ->
  Eff
    '[ ElasticEffect
     , MonoConfigEffect
     , Reader.Reader AppEnv
     , LoggerEffect
     , Err.Error ServerError
     , Retry
     , Fail.Fail
     , Concurrent.Concurrent
     , IOE
     ]
    a ->
  IO (Either ServerError a)
runLogin appEnv =
  runEff
    . Concurrent.runConcurrent
    . Fail.runFailIO
    . runRetry
    . Err.runErrorNoCallStack
    . runLoggerEffect
    . Reader.runReader appEnv
    . runMonoConfigFromEnv appEnv.config
    . runElasticEffect appEnv.bhEnv

storeStats :: OIDCEnv -> IO (Int, Int)
storeStats OIDCEnv {sessionStoreStorage} = do
  store <- readMVar sessionStoreStorage
  let count = Map.size store
      bytes = Map.foldlWithKey' (\acc key nonce -> acc + BS.length key + BS.length nonce) 0 store
  pure (count, bytes)

-- Accept either a redirect (login started) or a client error (rejected
-- before any state is kept). Anything else means the attempt did not
-- exercise the login handler.
startLogin :: AppEnv -> Maybe Text -> IO ()
startLogin appEnv uri = do
  result <- runLogin appEnv (handleLogin uri)
  case result of
    Left err
      | errHTTPCode err == 302 -> pure ()
      | errHTTPCode err >= 400 && errHTTPCode err < 500 -> pure ()
    Left err ->
      assertFailure $ "OpenID login failed closed with status " <> show (errHTTPCode err)
    Right _ ->
      assertFailure "OpenID login returned a body instead of redirecting or rejecting"

loginRequest :: [Text] -> ByteString -> Wai.Request
loginRequest path uri =
  Wai.defaultRequest
    { Wai.requestMethod = "GET"
    , Wai.rawPathInfo = encodeUtf8 ("/" <> Text.intercalate "/" path)
    , Wai.pathInfo = path
    , Wai.rawQueryString = "?redirectUri=" <> uri
    , Wai.queryString = [("redirectUri", Just uri)]
    , Wai.requestHeaders = [("Accept", "application/json")]
    }

-- Issue one unauthenticated request through the servant application, the
-- same 'rootServer' the process runs. No cookie and no bearer token.
hitLoginRoute :: AppEnv -> [Text] -> IO Int
hitLoginRoute appEnv path = runAppEnv appEnv $ do
  let cookieCfg = defaultCookieSettings
  jwtCfg <- asksJWT
  unsafeEff $ \es -> do
    let cfg = jwtCfg :. cookieCfg :. EmptyContext
        app = hoistEff @RootAPI es cfg (rootServer cookieCfg)
        req = loginRequest path "/after-login"
    statusVar <- newEmptyMVar
    _ <- app req $ \resp -> do
      putMVar statusVar (statusCode (Wai.responseStatus resp))
      pure ResponseReceived
    readMVar statusVar
 where
  asksJWT = do
    env <- Reader.ask @AppEnv
    pure env.aOIDC.localJWTSettings

abandonedLoginsAreBounded :: Assertion
abandonedLoginsAreBounded = do
  oidcEnv <- mkTestOIDCEnv
  appEnv <- mkLoginAppEnv oidcEnv
  -- Both mounts share handleLogin. Each request is anonymous.
  statusApi <- hitLoginRoute appEnv ["api", "2", "auth", "login"]
  statusRoot <- hitLoginRoute appEnv ["auth", "login"]
  assertEqual "api login route status" 302 statusApi
  assertEqual "root login route status" 302 statusRoot
  (seedCount, _) <- storeStats oidcEnv
  assertBool "unauthenticated login requests reach the in-memory login store" (seedCount >= 2)

  let wave label = for_ [1 .. burstSize] $ \i ->
        startLogin appEnv (Just (label <> "/" <> Text.pack (show i)))
  wave "/burst-a"
  (afterFirst, bytesFirst) <- storeStats oidcEnv
  wave "/burst-b"
  (afterSecond, bytesSecond) <- storeStats oidcEnv

  let addedCount = afterSecond - afterFirst
      addedBytes = bytesSecond - bytesFirst
  assertBool
    ( "second burst retained "
        <> show addedCount
        <> " new login states out of "
        <> show burstSize
        <> " abandoned attempts"
    )
    (addedCount < burstSize `div` 2)
  assertBool
    ( "second burst retained "
        <> show addedBytes
        <> " additional login-state bytes"
    )
    (addedBytes < max 1 (bytesFirst `div` 2))

oversizedRedirectIsNotRetained :: Assertion
oversizedRedirectIsNotRetained = do
  oidcEnv <- mkTestOIDCEnv
  appEnv <- mkLoginAppEnv oidcEnv
  (_beforeCount, beforeBytes) <- storeStats oidcEnv
  let huge = Text.replicate oversizedRedirectLen "r"
  startLogin appEnv (Just huge)
  (_afterCount, afterBytes) <- storeStats oidcEnv
  let retained = afterBytes - beforeBytes
  assertBool
    ( "login state retained "
        <> show retained
        <> " bytes of an oversized redirectUri"
    )
    (retained < oversizedRedirectLen `div` 2)
