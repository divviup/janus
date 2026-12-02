//! Provides a simple interface for retrying fallible HTTP requests.

use std::{error::Error as StdError, str::FromStr, time::Duration};

use backon::{Backoff, BackoffBuilder, ExponentialBackoff, ExponentialBuilder, Retryable};
use bytes::Bytes;
use futures::Future;
use http::{
    HeaderMap,
    uri::{InvalidUri, PathAndQuery},
};
use janus_messages::{
    AggregateShareId, AggregationJobId, AggregationJobStep, CollectionJobId, TaskId,
};
use querystring::querify;
use reqwest::StatusCode;
use tracing::{debug, warn};

use crate::http::HttpErrorResponse;

/// Traverse chain of source errors looking for an `std::io::Error`.
fn find_io_error(original_error: &reqwest::Error) -> Option<&std::io::Error> {
    let mut cause = original_error.source();
    while let Some(err) = cause {
        if let Some(typed) = err.downcast_ref() {
            return Some(typed);
        }
        cause = err.source();
    }

    None
}

/// Extends the Backon ExponentialBackoff and ExponentialBuilder to add a `total_delay` field, which
/// we use for deadlining in the collector's `poll_until_complete` method, as the underlying
/// Backoff implementation does not expose that delay after it's set.
#[derive(Copy, Clone, Debug)]
pub struct ExponentialWithTotalDelayBuilder {
    pub total_delay: Option<Duration>,
    builder: ExponentialBuilder,
}

impl Default for ExponentialWithTotalDelayBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl ExponentialWithTotalDelayBuilder {
    pub const fn new() -> Self {
        Self {
            total_delay: None,
            builder: ExponentialBuilder::new(),
        }
    }

    pub const fn with_min_delay(mut self, d: Duration) -> Self {
        self.builder = self.builder.with_min_delay(d);
        self
    }

    pub const fn with_max_delay(mut self, d: Duration) -> Self {
        self.builder = self.builder.with_max_delay(d);
        self
    }

    pub const fn with_factor(mut self, f: f32) -> Self {
        self.builder = self.builder.with_factor(f);
        self
    }

    pub const fn with_max_times(mut self, t: usize) -> Self {
        self.builder = self.builder.with_max_times(t);
        self
    }

    pub const fn without_max_times(mut self) -> Self {
        self.builder = self.builder.without_max_times();
        self
    }

    pub const fn with_jitter(mut self) -> Self {
        self.builder = self.builder.with_jitter();
        self
    }

    pub fn with_total_delay(mut self, d: Option<Duration>) -> Self {
        self.total_delay = d;
        self.builder = self.builder.with_total_delay(d);
        self
    }
}

impl BackoffBuilder for ExponentialWithTotalDelayBuilder {
    type Backoff = ExponentialBackoff;

    fn build(self) -> Self::Backoff {
        self.builder.build()
    }
}

/// An [`ExponentialBackoff`] with parameters suitable for most HTTP requests.
/// The parameters are copied from the parameters used in the GCP Go SDK[1].
///
/// AWS doesn't give us specific guidance on what intervals to use, but the GCP implementation cites
/// AWS blog posts so the same parameters are probably fine for both, and most HTTP APIs for that
/// matter.
///
/// [1]: https://github.com/googleapis/gax-go/blob/fbaf9882acf3297573f3a7cb832e54c7d8f40635/v2/call_option.go#L120
pub fn http_request_exponential_backoff() -> ExponentialWithTotalDelayBuilder {
    ExponentialWithTotalDelayBuilder::new()
        .with_min_delay(Duration::from_secs(1))
        .with_max_delay(Duration::from_secs(30))
        .with_factor(2.0)
        .with_jitter()
        .without_max_times()
        .with_total_delay(Some(Duration::from_secs(600)))
}

/// HttpResponse represents an HTTP response. It will typically be returned from
/// [`retry_http_request`].
#[derive(Clone, Debug)]
pub struct HttpResponse {
    status: StatusCode,
    headers: HeaderMap,
    body: Bytes,
}

impl HttpResponse {
    /// Returns the HTTP status code associated with this HTTP response.
    pub fn status(&self) -> StatusCode {
        self.status
    }

    /// Returns the headers associated with this HTTP response.
    pub fn headers(&self) -> &HeaderMap {
        &self.headers
    }

    /// Returns the body of the HTTP response.
    pub fn body(&self) -> &Bytes {
        &self.body
    }
}

/// Errors from handling `HeaderMap`.
#[derive(Debug, thiserror::Error)]
pub enum HeaderMapExtError {
    /// The HTTP location header is not in the response.
    #[error("location header misisng from response")]
    MissingLocationHeader,
    /// An HTTP location header was malformed.
    #[error("malformed location header {1}: {0}")]
    MalformedLocationHeader(&'static str, String),
    /// Response contains multiple HTTP location headers.
    #[error("multiple location headers in response")]
    MultipleLocationHeaders,
    /// Error from `janus_messages` crate.
    #[error("{0}: {1}")]
    Messages(&'static str, janus_messages::Error),
    /// Unexpected Task ID in the HTTP location header.
    #[error("unexpected task ID {0} in HTTP location header")]
    UnexpectedTaskId(TaskId),
    /// Unexpected aggregation job ID in the HTTP location header.
    #[error("unexpected aggregation job ID {0} in HTTP location header")]
    UnexpectedAggregationJobId(AggregationJobId),
    /// Unexpected aggregation job step in the HTTP location header.
    #[error("unexpected aggregation job step {0} in HTTP location header")]
    UnexpectedAggregationJobStep(AggregationJobStep),
    /// Invalid URI.
    #[error("{0}")]
    InvalidUri(#[from] InvalidUri),
    /// The query in a path in a location header was malformed.
    #[error("malformed query {1}: {0}")]
    MalformedQuery(&'static str, String),
}

/// Extension trait for [`HeaderMap`].
pub trait HeaderMapExt {
    /// Parse aggregation job ID and step from HTTP "Location" header and check the task ID.
    ///
    /// Returns `Ok(None)` if the header is absent, or an error if the header is present but
    /// malformed.
    fn aggregation_job_id_from_location(
        &self,
        task_id: TaskId,
    ) -> Result<(AggregationJobId, AggregationJobStep), HeaderMapExtError> {
        let location = self
            .location_header()?
            .ok_or(HeaderMapExtError::MissingLocationHeader)?;

        let id = Self::id_from_path(task_id, "aggregation_jobs", location.path())?;
        let step = Self::aggregation_job_step_from_query(location.query().ok_or_else(|| {
            HeaderMapExtError::MalformedLocationHeader("missing query", location.to_string())
        })?)?;

        Ok((id, step))
    }

    /// Validate the contents of an aggregation job location.
    ///
    /// When a helper defers aggregation job handling, the response headers MUST include a Location
    /// header pointing to the aggregation job with a step value matching what was sent ([1]). The
    /// leader doesn't use this information but verifies that it's correct.
    ///
    /// [1]: https://datatracker.ietf.org/doc/html/draft-ietf-ppm-dap-20#section-4.5.4.2
    fn validate_aggregation_job_location(
        &self,
        task_id: TaskId,
        expected_aggregation_job_id: AggregationJobId,
        expected_step: AggregationJobStep,
    ) -> Result<(), HeaderMapExtError> {
        let (job_id, step) = self.aggregation_job_id_from_location(task_id)?;
        if job_id != expected_aggregation_job_id {
            return Err(HeaderMapExtError::UnexpectedAggregationJobId(job_id));
        }
        if step != expected_step {
            return Err(HeaderMapExtError::UnexpectedAggregationJobStep(step));
        }

        Ok(())
    }

    /// Parse collection job ID from HTTP "Location" header and check the task ID.
    ///
    /// Returns `Ok(None)` if the header is absent, or an error if the header is present but
    /// malformed.
    fn collection_job_id_from_location(
        &self,
        task_id: TaskId,
    ) -> Result<Option<CollectionJobId>, HeaderMapExtError> {
        self.id_from_job_location(task_id, "collection_jobs")
    }

    /// Parse aggregate share ID from HTTP "Location" header and check the task ID.
    ///
    /// Returns `Ok(None)` if the header is absent, or an error if the header is present but
    /// malformed.
    fn aggregate_share_id_from_location(
        &self,
        task_id: TaskId,
    ) -> Result<Option<AggregateShareId>, HeaderMapExtError> {
        self.id_from_job_location(task_id, "aggregate_shares")
    }

    fn location_header(&self) -> Result<Option<PathAndQuery>, HeaderMapExtError>;

    fn id_from_path<JobId: FromStr<Err = janus_messages::Error>>(
        task_id: TaskId,
        middle_path_component: &'static str,
        path: &str,
    ) -> Result<JobId, HeaderMapExtError> {
        let mut components = path.rsplit("/");

        let mut next_component = || {
            components.next().ok_or_else(|| {
                HeaderMapExtError::MalformedLocationHeader(
                    "insufficient path components in location header",
                    path.to_string(),
                )
            })
        };

        let job_id = JobId::from_str(next_component()?)
            .map_err(|e| HeaderMapExtError::Messages("malformed job ID", e))?;

        if !next_component()?.eq(middle_path_component) {
            return Err(HeaderMapExtError::MalformedLocationHeader(
                "location header missing middle path component",
                path.to_string(),
            ));
        }

        let parsed_task_id = TaskId::from_str(next_component()?)
            .map_err(|e| HeaderMapExtError::Messages("malformed task ID", e))?;
        if parsed_task_id != task_id {
            return Err(HeaderMapExtError::UnexpectedTaskId(parsed_task_id));
        }

        if !next_component()?.eq("tasks") {
            return Err(HeaderMapExtError::MalformedLocationHeader(
                "location header missing tasks component",
                path.to_string(),
            ));
        }

        Ok(job_id)
    }

    /// Gets the [`AggregationJobStep`] from a raw query string.
    fn aggregation_job_step_from_query(
        query: &str,
    ) -> Result<AggregationJobStep, HeaderMapExtError> {
        let mut query_params = querify(query).into_iter().filter(|(key, _)| *key == "step");
        let (_, val) = query_params.next().ok_or_else(|| {
            HeaderMapExtError::MalformedQuery("missing step key", query.to_string())
        })?;

        if query_params.next().is_some() {
            return Err(HeaderMapExtError::MalformedQuery(
                "multiple step keys in query params",
                query.to_string(),
            ));
        }

        Ok(AggregationJobStep::from(val.parse::<u16>().map_err(
            |_| {
                HeaderMapExtError::MalformedQuery(
                    "value cannot be parsed as u16",
                    query.to_string(),
                )
            },
        )?))
    }

    /// Parse job ID from HTTP "Location" header and check the task ID.
    ///
    /// Returns `Ok(None)` if the header is absent, or an error if the header is present but
    /// malformed.
    fn id_from_job_location<JobId: FromStr<Err = janus_messages::Error>>(
        &self,
        task_id: TaskId,
        middle_path_component: &'static str,
    ) -> Result<Option<JobId>, HeaderMapExtError>;
}

impl HeaderMapExt for HeaderMap {
    fn location_header(&self) -> Result<Option<PathAndQuery>, HeaderMapExtError> {
        let mut location_headers = self.get_all(http::header::LOCATION).iter();
        let location_header = match location_headers.next() {
            Some(l) => l,
            None => return Ok(None),
        };

        if location_headers.next().is_some() {
            return Err(HeaderMapExtError::MultipleLocationHeaders);
        }

        Ok(Some(PathAndQuery::try_from(location_header.as_bytes())?))
    }

    fn id_from_job_location<JobId: FromStr<Err = janus_messages::Error>>(
        &self,
        task_id: TaskId,
        middle_path_component: &'static str,
    ) -> Result<Option<JobId>, HeaderMapExtError> {
        self.location_header()?
            .map(|h| Self::id_from_path(task_id, middle_path_component, h.path()))
            .transpose()
    }
}

/// HttpRetryError represents both an HTTP error and whether that error is
/// retryable. The result field can be either a problem doc
/// (`HttpErrorResponse`) or a direct error from `reqwest`. Since there are
/// error conditions from both which are retryable, a separate boolean tracks
/// that.
#[derive(Debug)]
struct HttpRetryError {
    result: Result<HttpErrorResponse, reqwest::Error>,
    retryable: bool,
}

impl HttpRetryError {
    fn retryable_error(err: reqwest::Error) -> HttpRetryError {
        HttpRetryError {
            result: Err(err),
            retryable: true,
        }
    }
    fn fatal_error(err: reqwest::Error) -> HttpRetryError {
        HttpRetryError {
            result: Err(err),
            retryable: false,
        }
    }

    async fn retryable_response(resp: reqwest::Response) -> HttpRetryError {
        HttpRetryError {
            result: Ok(HttpErrorResponse::from_response(resp).await),
            retryable: true,
        }
    }

    async fn fatal_response(resp: reqwest::Response) -> HttpRetryError {
        HttpRetryError {
            result: Ok(HttpErrorResponse::from_response(resp).await),
            retryable: false,
        }
    }
}

/// Executes the provided HTTP request function, retrying using the parameters in the provided
/// `ExponentialBackoff` if the [`reqwest::Error`] returned by `request_fn` is:
///
///   - a timeout
///   - a problem establishing a connection
///   - an HTTP status code indicating a server error
///   - HTTP status code 429 Too Many Requests
///
/// If the request eventually succeeds, an [`HttpResponse`] corresponding to the request returned by
/// `request_fn` is returned.
///
/// If an unretryable failure occurs or enough transient failures occur, then `Err(ret)` is
/// returned, where `ret` is the `Result<HttpErrorResponse, reqwest::Error>` corresponding to the
/// last call to `request_fn`. `HttpErrorResponse` is populated when the result was a successful
/// HTTP transaction indicating a failure, while `reqwest::Error` is populated when there is an
/// HTTP-level error such as a connection failure, timeout, or I/O error. Retryable failures are
/// logged.
///
/// # TODOs:
///
/// This function could take a list of HTTP status codes that should be considered retryable, so
/// that a caller could opt to retry when it sees 408 Request Timeout, but since none of the servers
/// this is currently used to communicate with ever return those statuses, we don't yet need that
/// feature.
#[allow(clippy::result_large_err)]
pub async fn retry_http_request<ResultFuture>(
    backoff: impl Backoff,
    request_fn: impl Fn() -> ResultFuture,
) -> Result<HttpResponse, Result<HttpErrorResponse, reqwest::Error>>
where
    ResultFuture: Future<Output = Result<reqwest::Response, reqwest::Error>>,
{
    retry_http_request_notify(backoff, |_, _| {}, request_fn).await
}

/// Executes the provided HTTP request function, retrying using the parameters in the provided
/// `ExponentialBackoff` if the [`reqwest::Error`] returned by `request_fn` is:
///
///   - a timeout
///   - a problem establishing a connection
///   - an HTTP status code indicating a server error
///   - HTTP status code 429 Too Many Requests
///
/// If the request eventually succeeds, an [`HttpResponse`] corresponding to the request returned by
/// `request_fn` is returned.
///
/// If an unretryable failure occurs or enough transient failures occur, then `Err(ret)` is
/// returned, where `ret` is the `Result<HttpErrorResponse, reqwest::Error>` corresponding to the
/// last call to `request_fn`. `HttpErrorResponse` is populated when the result was a successful
/// HTTP transaction indicating a failure, while `reqwest::Error` is populated when there is an
/// HTTP-level error such as a connection failure, timeout, or I/O error. Retryable failures are
/// logged.
///
/// Each retried failure notifies the provided `notify` [`FnMut`]. Note that a permanent failure
/// (either explicit, or due to too many transient failures) will _not_ notify the provided
/// notifier.
///
/// # TODOs:
///
/// This function could take a list of HTTP status codes that should be considered retryable, so
/// that a caller could opt to retry when it sees 408 Request Timeout, but since none of the servers
/// this is currently used to communicate with ever return those statuses, we don't yet need that
/// feature.
#[allow(clippy::result_large_err)]
pub async fn retry_http_request_notify<ResultFuture>(
    backoff: impl Backoff,
    mut notify: impl FnMut(&Result<HttpErrorResponse, reqwest::Error>, Duration),
    request_fn: impl Fn() -> ResultFuture,
) -> Result<HttpResponse, Result<HttpErrorResponse, reqwest::Error>>
where
    ResultFuture: Future<Output = Result<reqwest::Response, reqwest::Error>>,
{
    fn check_reqwest_result<T>(rslt: Result<T, reqwest::Error>) -> Result<T, HttpRetryError> {
        rslt.map_err(|err| {
            if err.is_timeout() || err.is_connect() {
                warn!(?err, "Encountered retryable network error");
                return HttpRetryError::retryable_error(err);
            }

            if let Some(io_error) = find_io_error(&err) {
                if let std::io::ErrorKind::ConnectionRefused
                | std::io::ErrorKind::ConnectionReset
                | std::io::ErrorKind::ConnectionAborted = io_error.kind()
                {
                    warn!(?err, "Encountered retryable network error");
                    return HttpRetryError::retryable_error(err);
                }
            }

            debug!("Encountered non-retryable network error");
            HttpRetryError::fatal_error(err)
        })
    }

    (|| async {
        let response = check_reqwest_result(request_fn().await)?;
        let status = response.status();
        if status.is_server_error() || status.is_client_error() {
            if is_retryable_http_status(status) {
                warn!(?response, "Encountered retryable HTTP error");
                return Err(HttpRetryError::retryable_response(response).await);
            } else {
                warn!(?response, "Encountered non-retryable HTTP error");
                return Err(HttpRetryError::fatal_response(response).await);
            }
        }
        let headers = response.headers().clone();
        let body = check_reqwest_result(response.bytes().await)?;

        Ok(HttpResponse {
            status,
            headers,
            body,
        })
    })
    .retry(backoff)
    .when(|e| e.retryable)
    .notify(|e, d| notify(&e.result, d))
    .await
    .map_err(|e| e.result)
}

pub fn is_retryable_http_status(status: StatusCode) -> bool {
    (status.is_server_error() && status != StatusCode::NOT_IMPLEMENTED)
        || status == StatusCode::TOO_MANY_REQUESTS
}

pub fn is_retryable_http_client_error(error: &reqwest::Error) -> bool {
    error.is_timeout() || error.is_connect() || error.is_request() || error.is_body()
}

#[cfg(feature = "test-util")]
#[cfg_attr(docsrs, doc(cfg(feature = "test-util")))]
pub mod test_util {
    use std::time::Duration;

    use super::ExponentialWithTotalDelayBuilder;

    /// An [`backon::ExponentialBackoff`] with parameters tuned for tests where we don't want to be
    /// retrying for 10 minutes.
    pub fn test_http_request_exponential_backoff() -> ExponentialWithTotalDelayBuilder {
        ExponentialWithTotalDelayBuilder::new()
            .with_min_delay(Duration::from_nanos(1))
            .with_max_delay(Duration::from_nanos(30))
            .with_factor(2.0)
            .without_max_times()
            // Since the total delay is not elapsed time, choosing 100ns here gives us
            // 7 retries.
            .with_total_delay(Some(Duration::from_nanos(100)))
    }

    /// A [`backon::ConstantBackoff`] that immediately retries a given number of times, and then
    /// gives up.
    #[derive(Copy, Clone)]
    pub struct LimitedRetryer {}

    impl LimitedRetryer {
        /// new should usually return self, but LimitedRetryer is a thin wrapper used only for
        /// tests.
        #[allow(clippy::new_ret_no_self)]
        pub fn new(max_retries: usize) -> ExponentialWithTotalDelayBuilder {
            ExponentialWithTotalDelayBuilder::new()
                .with_min_delay(Duration::from_nanos(1))
                .with_max_times(max_retries)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{str::FromStr, time::Duration};

    use assert_matches::assert_matches;
    use backon::BackoffBuilder;
    use http::{HeaderMap, HeaderName, HeaderValue};
    use http_api_problem::PROBLEM_JSON_MEDIA_TYPE;
    use janus_messages::{AggregationJobId, AggregationJobStep, CollectionJobId, TaskId};
    use reqwest::StatusCode;
    use tokio::net::TcpListener;
    use url::Url;

    use crate::{
        initialize_rustls,
        retries::{
            ExponentialWithTotalDelayBuilder, HeaderMapExt, HeaderMapExtError, retry_http_request,
            retry_http_request_notify, test_util::LimitedRetryer,
        },
        test_util::install_test_trace_subscriber,
    };

    #[tokio::test]
    async fn http_retry_client_error() {
        install_test_trace_subscriber();
        initialize_rustls();
        let mut server = mockito::Server::new_async().await;

        let mock_404 = server
            .mock("GET", "/")
            .with_status(StatusCode::NOT_FOUND.as_u16().into())
            .with_header("some-header", "some-value")
            .with_body("some-body") // once told me
            .expect(1)
            .create_async()
            .await;

        let http_client = reqwest::Client::builder().build().unwrap();

        // HTTP 404 should cause the client to give up after a single attempt, and the caller should
        // get `Err(Ok(HttpErrorResponse))`.
        let mut notify_count = 0;
        let response = retry_http_request_notify(
            LimitedRetryer::new(10).build(),
            |_, _| {
                notify_count += 1;
            },
            || async { http_client.get(server.url()).send().await },
        )
        .await
        .unwrap_err()
        .unwrap();

        assert_eq!(notify_count, 0);
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        mock_404.assert_async().await;
    }

    #[tokio::test]
    async fn http_retry_server_error() {
        install_test_trace_subscriber();
        initialize_rustls();
        let mut server = mockito::Server::new_async().await;

        let mock_500 = server
            .mock("GET", "/")
            .with_status(StatusCode::INTERNAL_SERVER_ERROR.as_u16().into())
            .with_header("some-header", "some-value")
            .with_body("some-body")
            .expect_at_least(2)
            .create_async()
            .await;

        let http_client = reqwest::Client::builder().build().unwrap();

        // We expect to eventually give up in the face of repeated HTTP 500, but the caller expects
        // an `HttpErrorResponse` so they can examine the error, which you can't get from a
        // `reqwest::Error`.
        let mut notify_count = 0;
        let response = retry_http_request_notify(
            LimitedRetryer::new(10).build(),
            |_, _| {
                notify_count += 1;
            },
            || async { http_client.get(server.url()).send().await },
        )
        .await
        .unwrap_err()
        .unwrap();

        // We check only that retries occurred, not the specific number of retries, because the
        // number of retries is nondeterministic.
        assert_eq!(notify_count, 10);
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        mock_500.assert_async().await;
    }

    #[tokio::test]
    async fn http_retry_server_error_unimplemented() {
        install_test_trace_subscriber();
        initialize_rustls();
        let mut server = mockito::Server::new_async().await;

        let mock_501 = server
            .mock("GET", "/")
            .with_status(StatusCode::NOT_IMPLEMENTED.as_u16().into())
            .expect(1)
            .create_async()
            .await;

        let http_client = reqwest::Client::builder().build().unwrap();

        let mut notify_count = 0;
        let response = retry_http_request_notify(
            LimitedRetryer::new(10).build(),
            |_, _| {
                notify_count += 1;
            },
            || async { http_client.get(server.url()).send().await },
        )
        .await
        .unwrap_err()
        .unwrap();

        assert_eq!(notify_count, 0);
        assert_eq!(response.status(), StatusCode::NOT_IMPLEMENTED);
        mock_501.assert_async().await;
    }

    #[tokio::test]
    async fn http_retry_server_error_eventually_succeeds() {
        install_test_trace_subscriber();
        initialize_rustls();
        let mut server = mockito::Server::new_async().await;

        let mock_500 = server
            .mock("GET", "/")
            .with_status(500)
            .expect_at_least(2)
            .create_async()
            .await;
        let mock_200 = server
            .mock("GET", "/")
            .with_status(200)
            .expect(1)
            .create_async()
            .await;

        let http_client = reqwest::Client::builder().build().unwrap();

        let mut notify_count = 0;
        retry_http_request_notify(
            LimitedRetryer::new(10).build(),
            |_, _| {
                notify_count += 1;
            },
            || async { http_client.get(server.url()).send().await },
        )
        .await
        .unwrap();

        assert_eq!(notify_count, 2);
        mock_200.assert_async().await;
        mock_500.assert_async().await;
    }

    #[tokio::test]
    async fn http_retry_timeout() {
        install_test_trace_subscriber();
        initialize_rustls();

        let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let bound_port = tcp_listener.local_addr().unwrap().port();

        let listener_task = tokio::spawn(async move {
            loop {
                let (_socket, _) = tcp_listener.accept().await.unwrap();
                // Deliberately do nothing with the socket to force a timeout in the client
                tokio::time::sleep(Duration::from_secs(10)).await;
            }
        });

        let url = Url::parse(&format!("http://127.0.0.1:{bound_port}")).unwrap();

        let http_client = reqwest::Client::builder()
            // Aggressively short timeout to force a timeout error
            .timeout(Duration::from_nanos(1))
            .build()
            .unwrap();

        let err = retry_http_request(LimitedRetryer::new(0).build(), || async {
            http_client.get(url.clone()).send().await
        })
        .await
        .unwrap_err()
        .unwrap_err();
        assert!(err.is_timeout(), "error = {err}");

        listener_task.abort();
        assert!(listener_task.await.unwrap_err().is_cancelled());
    }

    #[tokio::test]
    async fn http_retry_connection_reset() {
        install_test_trace_subscriber();
        initialize_rustls();

        let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let bound_port = tcp_listener.local_addr().unwrap().port();

        let listener_task = tokio::spawn(async move {
            // Accept connections on the TCP listener, then wait until we can read one byte from
            // them (indicating that the client has sent something). If we read successfully, drop
            // the socket so that the client will see a connection reset error.
            loop {
                let (socket, _) = tcp_listener.accept().await.unwrap();
                loop {
                    socket.readable().await.unwrap();

                    let mut buf = [0u8; 1];
                    match socket.try_read(&mut buf) {
                        Ok(1) => break,
                        Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            continue;
                        }
                        val => panic!("unexpected result from try_read {val:?}"),
                    }
                }
                drop(socket);
            }
        });

        let url = Url::parse(&format!("http://127.0.0.1:{bound_port}")).unwrap();

        let http_client = reqwest::Client::builder().build().unwrap();

        retry_http_request(LimitedRetryer::new(0).build(), || async {
            http_client.get(url.clone()).send().await
        })
        .await
        .unwrap_err()
        .unwrap_err();

        listener_task.abort();
        assert!(listener_task.await.unwrap_err().is_cancelled());
    }

    #[tokio::test]
    async fn http_retry_server_json_problem() {
        install_test_trace_subscriber();
        initialize_rustls();
        let mut server = mockito::Server::new_async().await;

        let mock_problem = server
            .mock("GET", "/")
            .with_status(400)
            .with_header("Content-Type", PROBLEM_JSON_MEDIA_TYPE)
            .with_body("{\"type\":\"evil://league_of_evil/bad.horse?hes.bad\"}")
            .expect(1)
            .create_async()
            .await;

        let http_client = reqwest::Client::builder().build().unwrap();

        let response = retry_http_request(LimitedRetryer::new(0).build(), || async {
            http_client.get(server.url()).send().await
        })
        .await
        .unwrap_err()
        .unwrap();

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            response.type_uri(),
            Some("evil://league_of_evil/bad.horse?hes.bad")
        );
        mock_problem.assert_async().await;
    }

    #[tokio::test]
    async fn http_retry_server_json_problem_versioned_doc() {
        install_test_trace_subscriber();
        initialize_rustls();
        let mut server = mockito::Server::new_async().await;

        // Ensure that even with a complex media type, we parse a problem
        // document.
        let mock_problem = server
            .mock("GET", "/")
            .with_status(418)
            .with_header(
                "Content-Type",
                "application/problem+json; charset=\"utf-8\"; version=4",
            )
            .with_body("{\"title\":\"too many eels\"}")
            .expect(1)
            .create_async()
            .await;

        let http_client = reqwest::Client::builder().build().unwrap();

        let response = retry_http_request(LimitedRetryer::new(0).build(), || async {
            http_client.get(server.url()).send().await
        })
        .await
        .unwrap_err()
        .unwrap();

        assert_eq!(response.status(), StatusCode::IM_A_TEAPOT);
        assert_eq!(response.title(), Some("too many eels"));
        mock_problem.assert_async().await;
    }

    #[tokio::test]
    async fn exponential_backoff_with_deadline() {
        let w_deadline_builder = ExponentialWithTotalDelayBuilder::new()
            .with_min_delay(Duration::from_millis(10))
            .with_max_delay(Duration::from_millis(30))
            .with_factor(2.0)
            .without_max_times()
            .with_total_delay(Some(Duration::from_millis(100)));
        let mut w_deadline = w_deadline_builder.build();

        // The main thrust of this test is here, that the total_delay is
        // still available after a build().
        assert_eq!(
            Some(Duration::from_millis(100)),
            w_deadline_builder.total_delay
        );

        assert_eq!(w_deadline.next(), Some(Duration::from_millis(10)));
        assert_eq!(w_deadline.next(), Some(Duration::from_millis(20)));
        assert_eq!(w_deadline.next(), Some(Duration::from_millis(30)));
        assert_eq!(w_deadline.next(), Some(Duration::from_millis(30)));
        // at 90 / 100 now, so that was our last result
        assert_eq!(w_deadline.next(), None);

        let no_deadline_builder = ExponentialWithTotalDelayBuilder::new()
            .with_min_delay(Duration::from_nanos(10))
            .with_max_delay(Duration::from_nanos(30))
            .with_factor(2.0)
            .with_max_times(4);

        let mut no_deadline = no_deadline_builder.build();

        assert_eq!(None, no_deadline_builder.total_delay);

        assert_eq!(no_deadline.next(), Some(Duration::from_nanos(10)));
        assert_eq!(no_deadline.next(), Some(Duration::from_nanos(20)));
        assert_eq!(no_deadline.next(), Some(Duration::from_nanos(30)));
        assert_eq!(no_deadline.next(), Some(Duration::from_nanos(30)));
        // Going to hit the max_times
        assert_eq!(no_deadline.next(), None);
    }

    fn header_map(h: &[(HeaderName, &str)]) -> HeaderMap {
        HeaderMap::from_iter(
            h.iter()
                .map(|(k, v)| (k.clone(), HeaderValue::from_str(v).unwrap())),
        )
    }

    #[test]
    fn collection_job_ids_from_location_header() {
        const COLLECTION_JOB_PATH: &str = "/tasks/ii_NZYRUHjMI9YCQMmD2ZJNUpLiVz1KHEg-ANpWWnG4/collection_jobs/_Ruk_njErWlidLK2YtFxPA";
        let task_id = TaskId::from_str("ii_NZYRUHjMI9YCQMmD2ZJNUpLiVz1KHEg-ANpWWnG4").unwrap();
        let collection_job_id = CollectionJobId::from_str("_Ruk_njErWlidLK2YtFxPA").unwrap();

        // Valid location header
        assert_eq!(
            header_map(&[(http::header::LOCATION, COLLECTION_JOB_PATH)])
                .collection_job_id_from_location(task_id)
                .unwrap()
                .unwrap(),
            collection_job_id,
        );

        // Valid location header with prefix
        assert_eq!(
            header_map(&[(
                http::header::LOCATION,
                "/some/path/prefix/tasks/ii_NZYRUHjMI9YCQMmD2ZJNUpLiVz1KHEg-ANpWWnG4/collection_jobs/_Ruk_njErWlidLK2YtFxPA",
            )])
            .collection_job_id_from_location(task_id)
            .unwrap()
            .unwrap(),
            collection_job_id,
        );

        // Valid location header with query parameter
        assert_eq!(
            header_map(&[(
                http::header::LOCATION,
                "/tasks/ii_NZYRUHjMI9YCQMmD2ZJNUpLiVz1KHEg-ANpWWnG4/collection_jobs/_Ruk_njErWlidLK2YtFxPA?query=param&key=value",
            )])
            .collection_job_id_from_location(task_id)
            .unwrap()
            .unwrap(),
            collection_job_id,
        );

        // Valid location header but mismatched task ID
        assert_matches!(
            header_map(&[(http::header::LOCATION, COLLECTION_JOB_PATH)])
                .collection_job_id_from_location(TaskId::from_str("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA").unwrap())
                .unwrap_err(),
            HeaderMapExtError::UnexpectedTaskId(error_task_id) => {
                assert_eq!(task_id, error_task_id);
            }
        );

        // Two valid location headers
        assert_matches!(
            header_map(&[
                (http::header::LOCATION, COLLECTION_JOB_PATH),
                (http::header::LOCATION, COLLECTION_JOB_PATH),
            ])
            .collection_job_id_from_location(task_id)
            .unwrap_err(),
            HeaderMapExtError::MultipleLocationHeaders
        );

        // No location header
        assert!(
            header_map(&[(http::header::RETRY_AFTER, COLLECTION_JOB_PATH)])
                .collection_job_id_from_location(task_id)
                .unwrap()
                .is_none(),
        );

        // Insufficient path components
        for missing_component in [
            "/ii_NZYRUHjMI9YCQMmD2ZJNUpLiVz1KHEg-ANpWWnG4/collection_jobs/_Ruk_njErWlidLK2YtFxPA",
            "/collection_jobs/_Ruk_njErWlidLK2YtFxPA",
            "/_Ruk_njErWlidLK2YtFxPA",
        ] {
            header_map(&[(http::header::LOCATION, missing_component)])
                .collection_job_id_from_location(task_id)
                .expect_err(missing_component);
        }

        // Malformed collection job ID
        assert_matches!(
            header_map(&[(
                http::header::LOCATION,
                "/tasks/ii_NZYRUHjMI9YCQMmD2ZJNUpLiVz1KHEg-ANpWWnG4/collection_jobs/TooShort"
            )])
            .collection_job_id_from_location(task_id)
            .unwrap_err(),
            HeaderMapExtError::Messages(..)
        );

        // Malformed middle component
        assert_matches!(
            header_map(&[(
                http::header::LOCATION,
                "/tasks/ii_NZYRUHjMI9YCQMmD2ZJNUpLiVz1KHEg-ANpWWnG4/malformed/_Ruk_njErWlidLK2YtFxPA"
            )])
            .collection_job_id_from_location(task_id)
            .unwrap_err(),
            HeaderMapExtError::MalformedLocationHeader(..)
        );

        // Malformed task ID
        assert_matches!(
            header_map(&[(
                http::header::LOCATION,
                "/tasks/TooShort/collection_jobs/_Ruk_njErWlidLK2YtFxPA"
            )])
            .collection_job_id_from_location(task_id)
            .unwrap_err(),
            HeaderMapExtError::Messages(..)
        );

        // Malformed tasks component
        assert_matches!(
            header_map(&[(
                http::header::LOCATION,
                "/malformed/ii_NZYRUHjMI9YCQMmD2ZJNUpLiVz1KHEg-ANpWWnG4/collection_jobs/_Ruk_njErWlidLK2YtFxPA"
            )])
            .collection_job_id_from_location(task_id)
            .unwrap_err(),
            HeaderMapExtError::MalformedLocationHeader(..)
        );
    }

    #[test]
    fn aggregation_job_ids_from_location_header() {
        const AGGREGATION_JOB_PATH: &str = "/tasks/ii_NZYRUHjMI9YCQMmD2ZJNUpLiVz1KHEg-ANpWWnG4/aggregation_jobs/_Ruk_njErWlidLK2YtFxPA";
        let task_id = TaskId::from_str("ii_NZYRUHjMI9YCQMmD2ZJNUpLiVz1KHEg-ANpWWnG4").unwrap();
        let aggregation_job_id = AggregationJobId::from_str("_Ruk_njErWlidLK2YtFxPA").unwrap();
        let aggregation_job_step = AggregationJobStep::from(1);

        // Valid location header
        assert_eq!(
            header_map(&[(
                http::header::LOCATION,
                &format!("{AGGREGATION_JOB_PATH}?step=1")
            )])
            .aggregation_job_id_from_location(task_id)
            .unwrap(),
            (aggregation_job_id, aggregation_job_step),
        );

        // Valid location header with extra query params to ignore
        assert_eq!(
            header_map(&[(
                http::header::LOCATION,
                &format!("{AGGREGATION_JOB_PATH}?key=value&step=1&other_key=value")
            )])
            .aggregation_job_id_from_location(task_id)
            .unwrap(),
            (aggregation_job_id, aggregation_job_step),
        );

        // No query
        assert_matches!(
            header_map(&[(http::header::LOCATION, AGGREGATION_JOB_PATH)])
                .aggregation_job_id_from_location(task_id)
                .unwrap_err(),
            HeaderMapExtError::MalformedLocationHeader(..)
        );

        // Query missing the step key
        assert_matches!(
            header_map(&[(
                http::header::LOCATION,
                &format!("{AGGREGATION_JOB_PATH}?key=value&other_key=value")
            )])
            .aggregation_job_id_from_location(task_id)
            .unwrap_err(),
            HeaderMapExtError::MalformedQuery(..)
        );

        // Query with multiple step keys
        assert_matches!(
            header_map(&[(
                http::header::LOCATION,
                &format!("{AGGREGATION_JOB_PATH}?step=1&step=2")
            )])
            .aggregation_job_id_from_location(task_id)
            .unwrap_err(),
            HeaderMapExtError::MalformedQuery(..)
        );
    }

    #[test]
    fn validate_aggregation_job_location() {
        const AGGREGATION_JOB_PATH: &str = "/tasks/ii_NZYRUHjMI9YCQMmD2ZJNUpLiVz1KHEg-ANpWWnG4/aggregation_jobs/_Ruk_njErWlidLK2YtFxPA?step=1";
        let task_id = TaskId::from_str("ii_NZYRUHjMI9YCQMmD2ZJNUpLiVz1KHEg-ANpWWnG4").unwrap();
        let aggregation_job_id = AggregationJobId::from_str("_Ruk_njErWlidLK2YtFxPA").unwrap();
        let aggregation_job_step = AggregationJobStep::from(1);

        let header_map = header_map(&[(http::header::LOCATION, AGGREGATION_JOB_PATH)]);

        assert_matches!(
            header_map
                .validate_aggregation_job_location(
                    TaskId::from_str("s3Y_9dN147b9wbMLD3BqW8y9QGVClBaNv2SGOI49mWs").unwrap(),
                    aggregation_job_id,
                    aggregation_job_step,
                )
                .unwrap_err(),
            HeaderMapExtError::UnexpectedTaskId(..)
        );

        assert_matches!(
            header_map
                .validate_aggregation_job_location(
                    task_id,
                    AggregationJobId::from_str("U_XZ_vW9yzIzURrYe4JuFQ").unwrap(),
                    aggregation_job_step,
                )
                .unwrap_err(),
            HeaderMapExtError::UnexpectedAggregationJobId(..)
        );

        assert_matches!(
            header_map
                .validate_aggregation_job_location(
                    task_id,
                    aggregation_job_id,
                    AggregationJobStep::from(22),
                )
                .unwrap_err(),
            HeaderMapExtError::UnexpectedAggregationJobStep(..)
        );
    }
}
