//! SA-15 (N2), H-034: where the authz consumer publishes a decision.
//! Broker-free — the routing decision is a pure function the consumer loop
//! applies to the delivery's AMQP `reply_to` property. What a broker then does
//! with it is in `authz_reply_queue_broker_test.rs`.

use axiam_amqp::connection::queues;
use axiam_amqp::reply_queue::{ReplyQueues, ReplyRoute};
use axiam_amqp::{AmqpConfig, AmqpError};

/// The routing key with `list` as the operator's setting.
fn key_with<'a>(list: &str, reply_to: Option<&'a str>) -> &'a str {
    ReplyQueues::parse(list)
        .expect("a list that may be set")
        .route(reply_to)
        .routing_key()
}

/// With the default setting, only what the broker named is answered: exclusive
/// queues, so each producer can read its own decisions from a queue only it
/// consumes, and direct reply-to.
#[test]
fn a_queue_the_broker_named_gets_the_response() {
    let gen_200 = format!("amq.gen-{}", "a".repeat(200));
    let direct_200 = format!("amq.rabbitmq.reply-to.{}", "a".repeat(200));
    for queue in [
        "amq.gen-JzTY20BRgKO-HjmUJj0wLg",
        "amq.gen-a",
        "amq.gen-_-_",
        gen_200.as_str(),
        "amq.rabbitmq.reply-to",
        "amq.rabbitmq.reply-to.g1h2AA5yZXBseQ",
        "amq.rabbitmq.reply-to.g1h2AA5y/Zx+BseQ==.a_b-c=",
        direct_200.as_str(),
    ] {
        assert_eq!(key_with("", Some(queue)), queue);
    }
}

/// Without a `reply_to` (or with an empty one) the response goes to the shared
/// queue, and that is not a refusal.
#[test]
fn without_reply_to_the_response_goes_to_the_shared_queue() {
    for none in [None, Some("")] {
        assert_eq!(key_with("", none), queues::AUTHZ_RESPONSE);
        assert_eq!(ReplyQueues::default().route(none), ReplyRoute::Shared);
    }
    assert_eq!(queues::AUTHZ_RESPONSE, "axiam.authz.response");
}

/// H-034: any other name could be another application's queue, and SR1-5: the
/// server's own queues are never answered on. The response goes to the shared
/// queue instead.
#[test]
fn any_other_reply_to_is_refused_and_answered_on_the_shared_queue() {
    let gen_201 = format!("amq.gen-{}", "a".repeat(201));
    let direct_201 = format!("amq.rabbitmq.reply-to.{}", "a".repeat(201));
    for queue in [
        // Somebody's queue.
        "billing.authz-replies",
        "billing",
        "a",
        " ",
        // The server's own.
        "axiam.mail.outbound",
        "axiam.webhook",
        "axiam.webhook.retry",
        "axiam.ssf_push.dlq",
        "axiam.audit.events",
        "axiam.authz.request",
        "axiam.",
        // Not what the broker makes.
        "amq.gen-",
        "amq.gen",
        "amq.gen-a.b",
        "amq.gen-a b",
        "amq.gen-a\n",
        "amq.gen-a\0",
        "amq.gen-\u{e9}",
        " amq.gen-a",
        "AMQ.GEN-a",
        gen_201.as_str(),
        "amq.direct",
        "amq.rabbitmq.trace",
        "amq.rabbitmq.reply-to.",
        "amq.rabbitmq.reply-tox",
        "amq.rabbitmq.reply-to.a\r\n",
        "amq.rabbitmq.reply-to.a*",
        direct_201.as_str(),
    ] {
        for list in ["", "invoices.replies,orders.*"] {
            let route = ReplyQueues::parse(list).unwrap().route(Some(queue));
            assert_eq!(route, ReplyRoute::Refused(queue), "{queue:?}");
            assert_eq!(route.routing_key(), queues::AUTHZ_RESPONSE);
        }
    }
}

/// What the operator listed: exact names, and prefixes ending in one `*`.
#[test]
fn a_listed_queue_gets_the_response() {
    let list = " billing.authz-replies , orders:*,,Team_7*, ";
    for queue in [
        "billing.authz-replies",
        "orders:",
        "orders:eu/1 anything",
        "Team_7-a",
    ] {
        assert_eq!(key_with(list, Some(queue)), queue);
    }
    for queue in [
        "billing.authz-replies.2",
        "billing.authz-reply",
        "Billing.authz-replies",
        "orders",
        "team_7-a",
        "axiam.webhook",
    ] {
        assert_eq!(key_with(list, Some(queue)), queues::AUTHZ_RESPONSE);
    }
    // And the broker's names still do.
    assert_eq!(key_with(list, Some("amq.gen-x")), "amq.gen-x");
}

/// An entry that would reach a reserved name, or that says something else than
/// it seems to, is an error and not a guess.
#[test]
fn a_bad_entry_is_an_error_that_names_it() {
    for (entry, why) in [
        ("axiam.webhook", "reserved"),
        ("axiam.*", "reserved"),
        ("axiam*", "reserved"),
        ("axia*", "reserved"),
        ("amq.gen-abc", "reserved"),
        ("amq.*", "reserved"),
        ("amq*", "reserved"),
        ("*", "reserved"),
        ("abc*", "fewer than 4"),
        ("bill*ing", "not its last"),
        ("*billing", "not its last"),
        ("billing**", "not its last"),
        ("billing replies", "character outside"),
        ("billing/replies", "character outside"),
        ("billing#", "character outside"),
        ("caf\u{e9}.replies", "character outside"),
        ("a\nb", "character outside"),
    ] {
        for list in [entry.to_owned(), format!("billing.ok,{entry}")] {
            let config = AmqpConfig {
                authz_reply_queues: list,
                ..AmqpConfig::default()
            };
            let err = config.authz_reply_queues().expect_err(entry);
            assert!(matches!(err, AmqpError::Config(_)), "{err:?}");
            let text = err.to_string();
            assert!(text.contains("AXIAM__AMQP__AUTHZ_REPLY_QUEUES"), "{text}");
            assert!(text.contains(why), "{entry:?}: {text}");
            assert!(!text.contains('\n'), "{text:?}");
        }
    }
    assert!(ReplyQueues::parse("abcd*,axiam,amqp.replies,a").is_ok());
}

/// The setting is a plain string, as an environment variable gives it, and is
/// empty unless set.
#[test]
fn the_setting_is_read_from_the_configuration() {
    assert_eq!(AmqpConfig::default().authz_reply_queues, "");
    let config: AmqpConfig =
        serde_json::from_str(r#"{ "authz_reply_queues": "billing.replies" }"#).unwrap();
    let queues = config.authz_reply_queues().unwrap();
    assert_eq!(
        queues.route(Some("billing.replies")),
        ReplyRoute::Requested("billing.replies")
    );
}
