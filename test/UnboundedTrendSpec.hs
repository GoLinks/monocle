-- | Security spec for metric trend bounds.
--
-- One metric-get request must not make the API walk a caller-chosen range one
-- slice at a time, and must not ask the search cluster for one histogram
-- bucket per step across that range. The cases below call the metricGet
-- handler used by POST /api/2/metric/get. They fail while that handler still
-- accepts an explicit interval that explodes, and they pass once every trend
-- stays within the limit, whether by rejecting the request or by doing less
-- work. A rejection that still issues the oversized queries does not pass.
module Main (main) where

import Prelude qualified as P
import Data.Aeson qualified as Aeson
import Data.Aeson.Key qualified as AesonKey
import Data.Aeson.KeyMap qualified as KeyMap
import Data.ByteString qualified as BS
import Data.IORef qualified as IORef
import Data.Text qualified as Text
import Data.Text.Lazy qualified as LazyText
import Data.Time (defaultTimeLocale, formatTime, parseTimeM)
import Monocle.Api.Jwt (AuthenticatedUser (AUser))
import Monocle.Api.Server (metricGet)
import Monocle.Api.Test (runAppEnv)
import Monocle.Config qualified as Config
import Monocle.Effects (hardcodedIndexName)
import Monocle.Env (AppEnv (..), OIDC (..), mkEnv)
import Monocle.Prelude
import Monocle.Protob.Metric qualified as MetricPB
import Network.HTTP.Types.Status (status200, status500)
import Network.Wai (Application, rawPathInfo, responseLBS, strictRequestBody)
import Network.Wai.Handler.Warp (withApplication)
import Servant.Auth.Server (AuthResult (..), defaultJWTSettings, generateKey)
import System.Timeout (timeout)
import Test.Tasty (TestTree, defaultMain, testGroup)
import Test.Tasty.HUnit (testCase)

-- | Largest search workload one trend request may impose.
--
-- This sits above the automatic year interval for a multi-decade window
-- (about sixty slices) and above the two-dozen buckets documented for a
-- short range. It sits below a week, day, or hour walk of a multi-year
-- window, and below a month walk back to the oldest accepted date.
maxTrendBackendWork :: Int
maxTrendBackendWork = 128

-- | How long one trend request is allowed to occupy the API worker.
requestBudgetMicroseconds :: Int
requestBudgetMicroseconds = 10_000_000

data Caller = Anonymous | SignedIn
  deriving (Show)

data Expectation = StayBounded | StayBoundedAndSucceed
  deriving (Eq, Show)

data TrendCase = TrendCase
  { tcName :: String
  , tcMetric :: Text
  , tcQuery :: Text
  , tcInterval :: Text
  , tcCaller :: Caller
  , tcExpect :: Expectation
  }

main :: IO ()
main =
  defaultMain
    $ testGroup "metric trend backend work is bounded" (toTest <$> allCases)

allCases :: [TrendCase]
allCases = attacks <> controls
 where
  attacks =
    reportedWindow
      <> sliceWalks
      <> histogramWalks
      <> otherIntervals
  reportedWindow =
    [ attack SignedIn "time_to_merge" "from:1970-01-01" "hour"
    , attack Anonymous "time_to_merge" "from:1970-01-01" "hour"
    , attack Anonymous "reviews" "from:1970-01-01" "hour"
    ]
  sliceWalks =
    [ attack SignedIn metric "from:2021-01-01 to:2021-01-15" "hour"
    | metric <- sliceMetrics
    ]
  histogramWalks =
    [ attack SignedIn metric "from:1970-01-01" "hour"
    | metric <- countHistoMetrics <> authorHistoMetrics
    ]
  otherIntervals =
    [ attack SignedIn "time_to_merge" "from:2020-01-01 to:2021-01-01" "day"
    , attack SignedIn "reviews" "from:2020-01-01 to:2021-01-01" "day"
    , attack SignedIn "time_to_merge" "from:2016-01-01 to:2021-01-01" "week"
    , attack SignedIn "reviews" "from:2016-01-01 to:2021-01-01" "week"
    , attack SignedIn "time_to_merge" "from:1970-01-01" "month"
    , attack SignedIn "reviews" "from:1970-01-01" "month"
    , attack SignedIn "change_authors" "from:1970-01-01" "day"
    ]
  controls =
    [ ok Anonymous "time_to_merge" "from:2021-01-01 to:2021-01-02" "hour"
    , ok SignedIn "time_to_merge" "from:2021-01-01 to:2021-01-02" "hour"
    , ok SignedIn "reviews" "from:2021-01-01 to:2021-01-02" "hour"
    , ok SignedIn "change_authors" "from:2021-01-01 to:2021-01-08" "day"
    , ok SignedIn "time_to_merge" "from:1970-01-01" "year"
    , ok SignedIn "reviews" "from:1970-01-01" "year"
    , ok SignedIn "change_authors" "from:1970-01-01" "year"
    ]

-- | Metrics whose trend issues one search or count per slice.
sliceMetrics :: [Text]
sliceMetrics =
  [ "change_with_tests_count"
  , "changes_self_merged_count"
  , "time_to_merge"
  , "time_to_merge_variance"
  , "first_review_mean_time"
  , "first_comment_mean_time"
  , "first_reviewer_mean_time"
  , "first_commenter_mean_time"
  , "commits_per_change"
  ]

-- | Metrics whose trend is one date histogram of event counts.
countHistoMetrics :: [Text]
countHistoMetrics =
  [ "changes_created"
  , "changes_merged"
  , "changes_abandoned"
  , "change_updates"
  , "reviews"
  , "comments"
  , "reviews_and_comments"
  ]

-- | Metrics whose trend is one date histogram of distinct authors.
authorHistoMetrics :: [Text]
authorHistoMetrics =
  [ "review_authors"
  , "comment_authors"
  , "change_authors"
  , "change_merged_authors"
  , "change_reviewed_authors"
  , "change_commented_authors"
  ]

attack :: Caller -> Text -> Text -> Text -> TrendCase
attack caller metric query interval =
  TrendCase
    { tcName = name caller metric query interval "stays bounded"
    , tcMetric = metric
    , tcQuery = query
    , tcInterval = interval
    , tcCaller = caller
    , tcExpect = StayBounded
    }

ok :: Caller -> Text -> Text -> Text -> TrendCase
ok caller metric query interval =
  TrendCase
    { tcName = name caller metric query interval "still succeeds"
    , tcMetric = metric
    , tcQuery = query
    , tcInterval = interval
    , tcCaller = caller
    , tcExpect = StayBoundedAndSucceed
    }

name :: Caller -> Text -> Text -> Text -> String -> String
name caller metric query interval what =
  P.unwords
    [ P.show caller
    , Text.unpack metric
    , Text.unpack interval
    , Text.unpack query
    , what
    ]

toTest :: TrendCase -> TestTree
toTest tc = testCase (tcName tc) (assertTrendBounded tc)

assertTrendBounded :: TrendCase -> Assertion
assertTrendBounded tc = do
  opsRef <- IORef.newIORef (0 :: Int)
  bodyRef <- IORef.newIORef ([] :: [LByteString])
  withApplication (pure $ stubApp opsRef bodyRef) $ \port -> do
    appEnv <- mkLocalAppEnv (Text.pack ("http://127.0.0.1:" <> show port))
    finished <-
      timeout requestBudgetMicroseconds
        $ tryAny
        $ runAppEnv appEnv (metricGet (toAuth tc.tcCaller) (mkRequest tc))
    ops <- IORef.readIORef opsRef
    bodies <- IORef.readIORef bodyRef
    let demand = foldl' max 0 (histogramBucketDemand <$> bodies)
    case finished of
      Nothing ->
        assertFailure
          $ P.unwords
            [ tcName tc
            , "did not finish within the request budget."
            , "backend calls so far:"
            , P.show ops
            ]
      Just outcome ->
        checkOutcome tc ops demand outcome

checkOutcome :: TrendCase -> Int -> Integer -> Either SomeException MetricPB.GetResponse -> Assertion
checkOutcome tc ops demand outcome = do
  assertBool (workMessage tc ops demand outcome) (ops <= maxTrendBackendWork)
  assertBool (workMessage tc ops demand outcome) (demand <= toInteger maxTrendBackendWork)
  when (tcExpect tc == StayBoundedAndSucceed) $ do
    case outcome of
      Left err ->
        assertFailure $ P.unwords [tcName tc, "failed:", P.show err]
      Right response ->
        assertBool
          (P.unwords [tcName tc, "was rejected:", P.show response])
          (not (isRejected response))

workMessage :: TrendCase -> Int -> Integer -> Either SomeException MetricPB.GetResponse -> String
workMessage tc ops demand outcome =
  P.unwords
    [ tcName tc
    , "issued"
    , P.show ops
    , "backend calls and asked for"
    , P.show demand
    , "histogram buckets (limit"
    , P.show maxTrendBackendWork <> ")."
    , "outcome:"
    , P.take 240 (either P.show P.show outcome)
    ]

isRejected :: MetricPB.GetResponse -> Bool
isRejected (MetricPB.GetResponse (Just (MetricPB.GetResponseResultError _))) = True
isRejected _ = False

toAuth :: Caller -> AuthResult AuthenticatedUser
toAuth Anonymous = Indefinite
toAuth SignedIn = Authenticated (AUser mempty "contributor" maxBound)

tenantName :: Config.IndexName
tenantName = hardcodedIndexName "demo"

mkRequest :: TrendCase -> MetricPB.GetRequest
mkRequest tc =
  MetricPB.GetRequest
    { MetricPB.getRequestIndex = from tenantName
    , MetricPB.getRequestUsername = "alice"
    , MetricPB.getRequestQuery = LazyText.fromStrict (tcQuery tc)
    , MetricPB.getRequestMetric = LazyText.fromStrict (tcMetric tc)
    , MetricPB.getRequestOptions =
        Just
          (MetricPB.GetRequestOptionsTrend (MetricPB.Trend (LazyText.fromStrict (tcInterval tc))))
    }

mkLocalAppEnv :: Text -> IO AppEnv
mkLocalAppEnv elastic = do
  bhEnv <- mkEnv elastic
  jwk <- generateKey
  let workspace = Config.mkTenant tenantName
      config' = Config.Config Nothing Nothing Nothing [workspace]
  wsRef <- newMVar $ fmap (const Config.Ready) (Config.mkWorkspaceStatus config')
  let aOIDC = OIDC Nothing (defaultJWTSettings jwk)
      config = pure (Config.ConfigStatus False config' wsRef)
  pure AppEnv {..}

stubApp :: IORef.IORef Int -> IORef.IORef [LByteString] -> Application
stubApp opsRef bodyRef req respond = do
  body <- strictRequestBody req
  IORef.modifyIORef' bodyRef (body :)
  n <- IORef.atomicModifyIORef' opsRef (\c -> let c' = c + 1 in (c', c'))
  -- Let the handler pass the limit by one call so the assertion can see it.
  if n > maxTrendBackendWork
    then respond $ responseLBS status500 [] "trend work exceeded the limit"
    else respond $ responseLBS status200 jsonHeaders (payloadFor req)
 where
  jsonHeaders = [("Content-Type", "application/json")]
  payloadFor request
    | "_count" `BS.isInfixOf` rawPathInfo request = countPayload
    | otherwise = searchPayload

-- | Empty but well-formed search cluster replies. The assertions count calls
-- and read the request body; they do not depend on document contents.
countPayload :: LByteString
countPayload = "{\"count\":0,\"_shards\":{\"total\":1,\"successful\":1,\"skipped\":0,\"failed\":0}}"

searchPayload :: LByteString
searchPayload =
  "{\"took\":0,\"timed_out\":false,\"_shards\":{\"total\":1,\"successful\":1,\"skipped\":0,\"failed\":0},\"hits\":{\"total\":{\"value\":0,\"relation\":\"eq\"},\"max_score\":null,\"hits\":[]},\"aggregations\":{\"agg1\":{\"value\":0,\"buckets\":[]}}}"

-- | Buckets a date histogram forces the cluster to build, from the request
-- body the API actually sent. Zero when the body does not extend the histogram
-- across empty buckets.
histogramBucketDemand :: LByteString -> Integer
histogramBucketDemand body = maybe 0 demandValue (Aeson.decode body)

demandValue :: Aeson.Value -> Integer
demandValue (Aeson.Object o) =
  max here nested
 where
  nested = foldl' max 0 (demandValue <$> KeyMap.elems o)
  here = case KeyMap.lookup (AesonKey.fromString "date_histogram") o of
    Just spec -> dateHistogramDemand spec
    Nothing -> 0
demandValue (Aeson.Array xs) = foldl' max 0 (demandValue <$> xs)
demandValue _ = 0

dateHistogramDemand :: Aeson.Value -> Integer
dateHistogramDemand (Aeson.Object spec)
  | forcesEmptyBuckets spec =
      case (KeyMap.lookup (AesonKey.fromString "extended_bounds") spec, intervalSeconds spec) of
        (Just (Aeson.Object bounds), Just step)
          | step > 0 ->
              case (boundTime (KeyMap.lookup (AesonKey.fromString "min") bounds), boundTime (KeyMap.lookup (AesonKey.fromString "max") bounds)) of
                (Just start, Just end) ->
                  max 1 (ceiling (realToFrac (abs (diffUTCTime end start)) / step :: Double))
                _ -> toInteger maxTrendBackendWork + 1
        (Just _, Just _) -> toInteger maxTrendBackendWork + 1
        _ -> 0
  | otherwise = 0
dateHistogramDemand _ = 0

-- | min_doc_count defaults to including empty buckets. A positive value drops them.
forcesEmptyBuckets :: Aeson.Object -> Bool
forcesEmptyBuckets spec = case KeyMap.lookup (AesonKey.fromString "min_doc_count") spec of
  Just (Aeson.Number n) -> n <= 0
  _ -> True

intervalSeconds :: Aeson.Object -> Maybe Double
intervalSeconds spec =
  (namedInterval =<< textField "calendar_interval")
    <|> (namedInterval =<< textField "fixed_interval")
    <|> (namedInterval =<< textField "interval")
 where
  textField key = case KeyMap.lookup (AesonKey.fromString key) spec of
    Just (Aeson.String t) -> Just t
    _ -> Nothing
  namedInterval t = case Text.toLower t of
    "hour" -> Just 3600
    "day" -> Just 86400
    "week" -> Just (7 * 86400)
    "month" -> Just (30.436875 * 86400)
    "year" -> Just (365.25 * 86400)
    other -> fixedInterval other
  fixedInterval t =
    let (digits, unit) = Text.span isDigit t
       in case (readMaybe (Text.unpack digits) :: Maybe Double, Text.toLower unit) of
          (Just n, "h") -> Just (n * 3600)
          (Just n, "d") -> Just (n * 86400)
          (Just n, "w") -> Just (n * 7 * 86400)
          (Just n, "m") -> Just (n * 30.436875 * 86400)
          (Just n, "y") -> Just (n * 365.25 * 86400)
          _ -> Nothing

boundTime :: Maybe Aeson.Value -> Maybe UTCTime
boundTime (Just (Aeson.String t)) = parseWholeTime t
boundTime _ = Nothing

parseWholeTime :: Text -> Maybe UTCTime
parseWholeTime raw = asum (tryFmt <$> formats)
 where
  formats = ["%F %R", "%FT%R", "%F", "%Y-%m", "%Y"]
  value = Text.unpack raw
  tryFmt fmt = do
    parsed <- parseTimeM False defaultTimeLocale fmt value
    guard (formatTime defaultTimeLocale fmt parsed == value)
    pure parsed

isDigit :: Char -> Bool
isDigit c = c >= '0' && c <= '9'
