//! AXIAM AMQP — RabbitMQ integration for async authorization and event processing.

pub mod audit_consumer;
pub mod authz_consumer;
pub mod cache_invalidation;
pub mod config;
mod confirm;
pub mod connection;
pub mod error;
pub mod internal_envelope;
pub mod mail_consumer;
pub mod mail_inprocess;
pub mod mail_publisher;
mod mail_schedule;
pub mod messages;
pub mod notification_publisher;
pub mod outbound;
pub mod reactor;
mod reconnect;
pub mod reply_queue;
pub mod trust_anchor_reload;
mod watchdog;
pub mod webhook_publisher;

pub use cache_invalidation::{
    CacheInvalidationPublisher, HEARTBEAT_MISS_THRESHOLD, InvalidationLiveness,
    PublisherChannelFactory, keep_cache_invalidation_consumer, keep_cache_invalidation_heartbeat,
    run_cache_invalidation_consumer,
};
pub use config::{AmqpConfig, AmqpTlsConfig, InternalQueuesConfig};
pub use connection::AmqpManager;
pub use connection::{exchanges, queues};
pub use error::AmqpError;
pub use internal_envelope::{InternalQueueGate, InternalSigner};
pub use mail_consumer::{start_mail_consumer, start_mail_consumer_until};
pub use mail_inprocess::{
    InProcessMailPublisher, InProcessMailQueue, in_process_mail_channel,
    spawn_in_process_mail_worker, spawn_in_process_mail_worker_default,
};
pub use mail_publisher::MailOutboundPublisher;
pub use messages::{MailType, OutboundMailMessage, WebhookMessage};
pub use notification_publisher::NotificationPublisher;
pub use outbound::{
    AmqpOutboundPublisher, IN_FLIGHT_STOP_GRACE, InProcessConsumerEnd, InProcessOutbound,
    InProcessOutboundPublisher, InProcessShutdown, OutboundConsumerError, OutboundDeliverers,
    OutboundRetryConfig, OutboundTopology, STOPPED_REASON, run_outbound_consumer,
    spawn_in_process_consumer, spawn_outbound_consumer,
};
pub use reactor::{
    ChainResult, DEFAULT_HEALTH_FAILURE_SAMPLE_LIMIT, DEFAULT_HEALTH_LOOKBACK_HOURS,
    DispatchFailure, DispatchingReactorGate, InFlightLimiter, LapinReactorTransport,
    NoopReactorGate, REACTOR_TRANSPORT_DISCONNECTED, ReactorAuditSink, ReactorEventMessage,
    ReactorGateConfig, ReactorHealth, ReactorReply, ReactorRoutingTable, ReactorSource,
    ReactorTransport, ReplyDecision, ReplyRejection, RepositoryAuditSink, RepositoryReactorSource,
    UnavailableReactorTransport, recent_health, run_chain,
};
pub use reply_queue::ReplyQueues;
pub use trust_anchor_reload::{
    TrustAnchorReloadPublisher, keep_trust_anchor_reload_consumer, run_trust_anchor_reload_consumer,
};
pub use webhook_publisher::WebhookPublisher;
