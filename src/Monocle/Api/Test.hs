{-# LANGUAGE OverloadedRecordDot #-}

module Monocle.Api.Test (mkAppEnv, mkAppEnvEnforcingAuth, mkAppEnvFromConfig, runAppEnv, withTestApi, withTestApiKeepIndex) where

import Control.Exception (bracket)
import Data.ByteString qualified as B
import Data.Map.Strict qualified as HM
import Monocle.Api.Jwt (OIDCEnv (..))
import Monocle.Backend.Index qualified as I
import Monocle.Client
import Monocle.Config qualified as Config
import Monocle.Env
import Monocle.Main
import Monocle.Prelude
import Network.HTTP.Client qualified as HTTP
import Network.HTTP.Mock (withMockedManager)
import Network.Wai
import Servant.Auth.Server (
  defaultCookieSettings,
  defaultJWTSettings,
  generateKey,
 )
import Web.OIDC.Client qualified as O

import Database.Bloodhound qualified as BH (BHEnv)
import Effectful.Error.Static qualified as E
import Effectful.Fail qualified as E
import Effectful.Reader.Static qualified as E
import Monocle.Effects
import Servant (Context (..), ServerError)

import Effectful.Concurrent.MVar qualified as E
import Effectful.Servant qualified

-- Create the AppEnv, necesary to create the monocle api Wai Application
mkAppEnv :: Config.Index -> IO AppEnv
mkAppEnv workspace = mkAppEnvFromConfig (Config.Config Nothing Nothing Nothing [workspace]) Nothing

-- | Same as 'mkAppEnv' for an already assembled config and optional OIDC env.
-- The OIDC env is what 'Monocle.Main.run' installs after a provider is configured.
mkAppEnvFromConfig :: Config.Config -> Maybe OIDCEnv -> IO AppEnv
mkAppEnvFromConfig config' oidcEnv = do
  bhEnv <- mkEnv'
  let ws = Config.mkWorkspaceStatus config'
  wsRef <- newMVar $ fmap (const Config.Ready) ws
  jwk <- generateKey
  let aOIDC = OIDC oidcEnv (defaultJWTSettings jwk)
      config = pure (Config.ConfigStatus False config' wsRef)
  pure $ AppEnv {..}

-- | App env whose provider requires a login for every checked API call.
-- The provider record is local and is never used to contact an issuer.
mkAppEnvEnforcingAuth :: Config.Config -> IO AppEnv
mkAppEnvEnforcingAuth config' = do
  storage <- newMVar (HM.empty :: HM.Map O.State O.Nonce)
  manager <- HTTP.newManager HTTP.defaultManagerSettings
  let configuration =
        O.Configuration
          { O.issuer = "https://issuer.example"
          , O.authorizationEndpoint = "https://issuer.example/auth"
          , O.tokenEndpoint = "https://issuer.example/token"
          , O.userinfoEndpoint = Nothing
          , O.revocationEndpoint = Nothing
          , O.jwksUri = "https://issuer.example/jwks"
          , O.responseTypesSupported = ["code"]
          , O.subjectTypesSupported = ["public"]
          , O.idTokenSigningAlgValuesSupported = []
          , O.scopesSupported = Nothing
          , O.tokenEndpointAuthMethodsSupported = Nothing
          , O.claimsSupported = Nothing
          }
      provider = O.Provider {O.configuration = configuration, O.jwkSet = []}
      oidc =
        O.setCredentials
          "test-client"
          "placeholder-client-secret"
          "http://localhost/api/2/auth/cb"
          (O.newOIDC provider)
      oidcEnv =
        OIDCEnv
          { oidc
          , manager
          , provider
          , redirectUri = "http://localhost/api/2/auth/cb"
          , sessionStoreStorage = storage
          , providerConfig =
              Config.OIDCProviderConfig
                { opIssuerURL = "https://issuer.example/"
                , opClientID = "test-client"
                , opClientSecret = "placeholder-client-secret"
                , opAppPublicURL = "http://localhost/"
                , opUserClaim = Nothing
                , opEnforceAuth = True
                , opName = "test-provider"
                }
          }
  mkAppEnvFromConfig config' (Just oidcEnv)

-- | Run the test effects list using an existing AppEnv. This is useful for legacy test written for QueryM ()
runAppEnv :: AppEnv -> Eff '[ElasticEffect, MonoConfigEffect, E.Reader AppEnv, LoggerEffect, E.Error ServerError, Retry, E.Fail, E.Concurrent, IOE] a -> IO a
runAppEnv appEnv =
  runEff
    . E.runConcurrent
    . E.runFailIO
    . runRetry
    . (fmap (fromRight (error "oops")) . E.runErrorNoCallStack)
    . runLoggerEffect
    . E.runReader appEnv
    . runMonoConfigFromEnv appEnv.config
    . runElasticEffect (appEnv.bhEnv :: BH.BHEnv)

-- | Run the api effects and provide a http client to the callback for api testing.
withTestApi :: IO AppEnv -> (MonocleClient -> IO ()) -> Assertion
withTestApi = withTestApi' True

-- | Like 'withTestApi', but leave the indexes in place for a later call.
withTestApiKeepIndex :: IO AppEnv -> (MonocleClient -> IO ()) -> Assertion
withTestApiKeepIndex = withTestApi' False

withTestApi' :: Bool -> IO AppEnv -> (MonocleClient -> IO ()) -> Assertion
withTestApi' removeIndexAfter appEnv' testCb = bracket appEnv' cleanup runTest
 where
  cleanup appEnv = when removeIndexAfter $ cleanIndex appEnv
  -- Using a mockedManager, run the Api behind a MonocleClient for the tests
  runTest :: AppEnv -> Assertion
  runTest appEnv = runAppEnv appEnv testSetup
   where
    -- testSetup :: TestEffects es => Eff es ()
    testSetup = do
      conf <- Config.csConfig <$> liftIO appEnv.config
      let indexes = Config.getWorkspaces conf
          cookieCfg = defaultCookieSettings
          jwtCfg = appEnv.aOIDC.localJWTSettings
          cfg = jwtCfg :. cookieCfg :. EmptyContext
      traverse_
        (\index -> dieOnEsError $ runEmptyQueryM index I.ensureIndex)
        indexes
      unsafeEff $ \es ->
        let app = Effectful.Servant.hoistEff @RootAPI es cfg (rootServer cookieCfg)
            withManager manager = do
              withClient "http://localhost" (Just manager) $ \client -> do
                testCb client
         in withMockedManager (dropVersionPath app) withManager

  -- TODO: check if dropVersionPath is still necessary
  dropVersionPath app' req = do
    app'
      ( req
          { rawPathInfo = B.drop (B.length "/api/2/") (rawPathInfo req)
          , pathInfo = drop 2 (pathInfo req)
          }
      )
  -- Remove the index
  cleanIndex :: AppEnv -> IO ()
  cleanIndex appEnv = runAppEnv appEnv $ do
    conf <- Config.csConfig <$> getReloadConfig
    let indexes = Config.getWorkspaces conf
    traverse_
      (\index -> runEmptyQueryM index I.removeIndex)
      indexes
