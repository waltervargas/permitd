pub mod enrich;
pub mod handler;
#[cfg(test)]
pub mod test_harness;

use axum::{Router, routing::get};
use std::sync::Arc;
use tower_http::trace::TraceLayer;

/// The permitd HTTP app, as served by `permitd serve`.
pub fn app(state: Arc<handler::AppState>) -> Router {
    Router::new()
        .route("/healthz", get(handler::health_check))
        .route("/readyz", get(handler::health_check))
        .fallback(handler::handle_request)
        .with_state(state)
        .layer(TraceLayer::new_for_http())
}
