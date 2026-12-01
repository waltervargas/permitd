use bytes::Bytes;
use http_body_util::combinators::BoxBody;
use hyper::body::Incoming;
use hyper::client::conn::http1;
use hyper::Request;
use hyper_util::rt::TokioIo;
use tokio::net::UnixStream;

use crate::error::AppError;

pub struct UnixSocketProxy {
    socket_path: String,
}

impl UnixSocketProxy {
    /// A permitd-originated GET to the upstream socket (lookups before authorization).
    pub async fn get_json(
        &self,
        path_and_query: &str,
    ) -> Result<(hyper::StatusCode, serde_json::Value), AppError> {
        use http_body_util::BodyExt;
        let req = Request::builder()
            .method("GET")
            .uri(path_and_query)
            .header("host", "d")
            .body(BoxBody::new(
                http_body_util::Empty::<Bytes>::new().map_err(|never| match never {}),
            ))
            .map_err(|e| AppError::Proxy(format!("lookup request: {e}")))?;
        let resp = self.forward(req).await?;
        let status = resp.status();
        let bytes = resp
            .into_body()
            .collect()
            .await
            .map_err(|e| AppError::Proxy(format!("lookup body: {e}")))?
            .to_bytes();
        let json = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
        Ok((status, json))
    }

    pub fn new(socket_path: String) -> Self {
        Self { socket_path }
    }

    pub async fn forward(
        &self,
        req: Request<BoxBody<Bytes, hyper::Error>>,
    ) -> Result<hyper::Response<Incoming>, AppError> {
        let stream = UnixStream::connect(&self.socket_path).await.map_err(|e| {
            AppError::Proxy(format!(
                "Failed to connect to {}: {}",
                self.socket_path, e
            ))
        })?;
        let io = TokioIo::new(stream);
        let (mut sender, conn) = http1::handshake(io)
            .await
            .map_err(|e| AppError::Proxy(format!("Handshake failed: {}", e)))?;
        tokio::spawn(async move {
            if let Err(e) = conn.await {
                tracing::error!("Connection error: {}", e);
            }
        });
        sender
            .send_request(req)
            .await
            .map_err(|e| AppError::Proxy(format!("Request failed: {}", e)))
    }
}
