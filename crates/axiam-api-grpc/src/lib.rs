//! AXIAM gRPC API — Authorization, user, and token services via Tonic.

pub mod config;
pub mod middleware;
pub mod server;
pub mod services;
pub(crate) mod tls_incoming;

/// Generated protobuf/gRPC types for the `axiam.v1` package.
pub mod proto {
    tonic::include_proto!("axiam.v1");

    axiam_core::redacted_debug!(
        ValidateCredentialsRequest,
        ValidateTokenRequest,
        IntrospectTokenRequest,
    );
}

pub use config::GrpcConfig;
pub use server::{GrpcTls, start_grpc_server};
pub use services::ReactorAdminServiceImpl;
pub use tls_incoming::ClientChainExpiry;

#[cfg(test)]
mod redaction_tests;
