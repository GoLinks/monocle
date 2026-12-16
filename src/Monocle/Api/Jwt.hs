module Monocle.Api.Jwt (
  --- JWT
  doGenJwk,
  AuthenticatedUser (..),
  --- OIDC Flow
  OIDCEnv (..),
  LoginInUser (..),
  initOIDCEnv,
  mkSessionStore,
  OIDCState (OIDCState),
  decodeOIDCState,
  validRedirectUri,
) where

import Control.Monad.Random (genByteString)
import Control.Monad.Random qualified as Random
import Crypto.Hash.SHA256 (hash)
import Crypto.JWT (JWK, fromOctets)
import Data.Aeson (decode)
import Data.Base64.Types qualified as B64
import Data.ByteString qualified as BS
import Data.ByteString.Base64 qualified as B64
import Data.ByteString.Lazy qualified as BSL
import Data.Map.Strict qualified as HM
import Data.Text qualified as T
import Data.Time.Clock.POSIX (getPOSIXTime)
import Monocle.Config (OIDCProviderConfig (..))
import Monocle.Config qualified as Config
import Monocle.Prelude hiding (Error)
import Network.HTTP.Client (Manager)
import Servant.Auth.Server (
  FromJWT,
  ToJWT,
 )
import Text.Blaze (ToMarkup (..))
import Text.Blaze.Html5 qualified as H
import Web.OIDC.Client qualified as O

--- * JWT handling

doGenJwk :: Maybe ByteString -> IO JWK
doGenJwk keyM = case keyM of
  Just key | BS.length key >= 64 -> pure $ keyFromBS key
  _ -> randomJWK
 where
  randomJWK = keyFromBS <$> genRandom
  keyFromBS = fromOctets . take 64 . BSL.unpack . from

type MUidMap = Map Config.IndexName Text

-- Will be added as the 'dat' unregistered claim
data AuthenticatedUser = AUser
  { -- A mapping that contains a Monocle UID by Index name
    aMuidMap :: MUidMap
  , -- A default Monocle UID to be used when aMuidMap is empty
    aDefaultMuid :: Text
  , -- Epoch value after which a user session must be considered outdated
    aAuthUntil :: Int
  }
  deriving (Generic, Show)

instance ToJSON AuthenticatedUser

instance FromJSON AuthenticatedUser

instance ToJWT AuthenticatedUser

instance FromJWT AuthenticatedUser

--- $ OIDC Flow

data OIDCEnv = OIDCEnv
  { oidc :: O.OIDC
  , manager :: Manager
  , provider :: O.Provider
  , redirectUri :: ByteString
  , sessionStoreStorage :: MVar (HM.Map O.State O.Nonce)
  , providerConfig :: OIDCProviderConfig
  }

newtype LoginInUser = LoginInUser {liRedirectURI :: Text} deriving (Show)

instance ToMarkup LoginInUser where
  toMarkup LoginInUser {..} = H.docTypeHtml do
    H.head
      $ H.title "Redirecting after a successful login ..."
    H.body do
      H.script (H.toHtml ("window.location='" <> liRedirectURI <> "';"))

initOIDCEnv :: OIDCProviderConfig -> IO OIDCEnv
initOIDCEnv providerConfig@OIDCProviderConfig {..} = do
  manager <- newOpenSSLManager
  provider <- O.discover opIssuerURL manager
  sessionStoreStorage <- newMVar HM.empty
  let redirectUri = encodeUtf8 opAppPublicURL <> "api/2/auth/cb"
      clientId = encodeUtf8 opClientID
      clientSecret = encodeUtf8 opClientSecret
      oidc = O.setCredentials clientId clientSecret redirectUri (O.newOIDC provider)
  pure OIDCEnv {..}

data OIDCState = OIDCState
  { randomT :: Text
  , uri :: Maybe Text
  , -- Epoch value at which the login attempt started
    issuedAt :: Maybe Int
  }
  deriving (Generic, Show)

-- | Login attempts not completed by the provider callback within this
-- number of seconds are refused and discarded.
loginStateTTL :: Int
loginStateTTL = 600

-- | Maximum number of outstanding login attempts kept in memory.
maxLoginStates :: Int
maxLoginStates = 1024

-- | Maximum length of the redirect URI carried through the login flow.
maxRedirectUriLength :: Int
maxRedirectUriLength = 2048

instance FromJSON OIDCState

instance ToJSON OIDCState

decodeOIDCState :: ByteString -> Maybe OIDCState
decodeOIDCState bs = case B64.decodeBase64Untyped bs of
  Right json -> decode $ from json
  Left _ -> Nothing

mkSessionStore :: OIDCEnv -> Maybe O.State -> Maybe Text -> O.SessionStore IO
mkSessionStore OIDCEnv {sessionStoreStorage} stateM uriM = do
  let sessionStoreGenerate = do
        rb <- liftIO genRandomB64
        now <- getEpoch
        let s = OIDCState (decodeUtf8 rb) (uriM >>= \uri' -> if validRedirectUri uri' then Just uri' else Nothing) (Just now)
        pure (B64.extractBase64 . B64.encodeBase64' $ BSL.toStrict $ encode s)
      sessionStoreSave = storeSave
      sessionStoreGet = storeGet
      sessionStoreDelete = case stateM of
        Just state' -> modifyMVar_ sessionStoreStorage $ \store -> pure $ HM.delete state' store
        Nothing -> pure ()
   in O.SessionStore {..}
 where
  storeSave :: O.State -> O.Nonce -> IO ()
  storeSave state' nonce = do
    now <- getEpoch
    modifyMVar_ sessionStoreStorage $ \store ->
      pure $ HM.insert state' nonce (makeRoom now store)
  storeGet :: O.State -> IO (Maybe O.Nonce)
  storeGet state' = do
    now <- getEpoch
    store <- readMVar sessionStoreStorage
    pure $ if isLiveState now state' then HM.lookup state' store else Nothing

-- | Ensure the store has room for one more login attempt. Expired attempts
-- are dropped first, then the oldest quarter of the store when it is still full.
makeRoom :: Int -> HM.Map O.State O.Nonce -> HM.Map O.State O.Nonce
makeRoom now store
  | HM.size store < maxLoginStates = store
  | HM.size live < maxLoginStates = live
  | otherwise = foldl' (flip HM.delete) live oldest
 where
  live = HM.filterWithKey (\state' _ -> isLiveState now state') store
  oldest = map fst . take (maxLoginStates `div` 4) . sortOn snd $ map withIssuedAt (HM.keys live)
  withIssuedAt state' = (state', fromMaybe 0 (stateIssuedAt state'))

stateIssuedAt :: O.State -> Maybe Int
stateIssuedAt state' = decodeOIDCState state' >>= issuedAt

isLiveState :: Int -> O.State -> Bool
isLiveState now state' = case stateIssuedAt state' of
  Just ts -> ts <= now && now - ts <= loginStateTTL
  Nothing -> False

validRedirectUri :: Text -> Bool
validRedirectUri uri' = T.length uri' <= maxRedirectUriLength

getEpoch :: IO Int
getEpoch = truncate <$> getPOSIXTime

-- | Generate a random fixed size string of 42 char base64 encoded
genRandomB64 :: IO ByteString
genRandomB64 = B64.extractBase64 . B64.encodeBase64' . hash <$> genRandom

-- | Generate a random fixed size string of 1024 Bytes
genRandom :: IO ByteString
genRandom = do
  g <- Random.newStdGen
  let (bs, _ng) = genByteString 1024 g
  pure bs
