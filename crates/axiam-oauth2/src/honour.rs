//! The honour lane: what a security-bearing authentication-request parameter
//! actually does (W4, plan §4.2/§4.3/§4.4).
//!
//! W1 parsed `prompt`, `max_age`, `acr_values`, `claims.id_token.acr` and
//! `id_token_hint` and honoured none of them. W2 recorded, on every session,
//! the evidence that would be needed to answer them. W3 built the browser
//! login hop, so that "the answer is: authenticate the user again" became a
//! thing the authorization endpoint could actually *do*. This module is where
//! those three become one decision, **for a client registered
//! `authn_request_params = honour` and for nobody else**.
//!
//! It is a pure function over four things — what was asked, what the session
//! proves, who the request is acting for, and whether this request has already
//! been through the login hop once — so that every hard case in the plan is a
//! unit test rather than an HTTP round trip.
//!
//! # The shape of the answer
//!
//! [`evaluate`] returns one of three things, and the caller cannot confuse
//! them:
//!
//! - [`Outcome::Proceed`] — issue a code, and record this `acr` on it.
//! - [`Outcome::Interact`] — send the browser through the login hop, demanding
//!   at most the one factor named. This is the only arm that produces a login
//!   redirect, and it is unreachable when the request carries `prompt=none`.
//! - [`Outcome::Refuse`] — a terminal OIDC error, redirected to the relying
//!   party's registered `redirect_uri` by the caller.
//!
//! # Why the return leg matters so much
//!
//! `authorize → /login → authorize` terminates because the second leg carries
//! [`crate::login_hop::LOGIN_HOP_MARKER`] and this module never asks for a
//! second interaction when it sees one. That turns every requirement into two
//! questions rather than one: *can this session satisfy it?* and, if not,
//! *have we already tried?* A requirement that survives one interaction is
//! answered — with a token when what was asked was voluntary (an `acr_values`
//! preference) or has demonstrably happened (a `prompt=login` with the record
//! of its first leg, below), and with an error when it was not (`max_age`, an
//! essential `acr`, an `id_token_hint` naming somebody else).
//!
//! `prompt=none` reads the marker too, and reads it as a *refusal condition*:
//! a request that has been through the login page has, by definition, had the
//! interaction it asked not to have, so it is answered `login_required` rather
//! than with a code. That is what closes the one gap the carrier split would
//! otherwise leave — a pushed request whose `prompt=none` cannot be read until
//! after the handle is consumed, i.e. after the hop has already happened.
//!
//! The marker travels in a URL, so anybody holding the browser can send one.
//! It never selects a principal, it never adds a claim, and (H-009) it is never
//! evidence that an interaction took place. For `prompt=login`, `consent`,
//! `select_account` and `max_age=0` that evidence is the record the server
//! wrote on the first leg ([`FirstLeg`]): the caller hands it over only when it
//! is live, unspent and belongs to this tenant, client and browser, and the
//! session must have authenticated after it. Without it the answer is
//! `login_required`, not another hop, so a lost cookie cannot make a loop.
//!
//! # `max_age = 0`
//!
//! **Decision D-14 (T23.1.4): `max_age=0` is handled as `prompt=login`.**
//! OIDC Core §3.1.2.1 (1.0 incorporating errata set 2) re-authenticates when
//! the elapsed time is *greater than* `max_age` and says `max_age=0` is
//! equivalent to `prompt=login`. The plan's literal `elapsed >= max_age`
//! applied to `0` meant the reauthentication the hop produces was itself
//! "too old" (`0 >= 0`), so the return leg answered `login_required` and an RP
//! sending `max_age=0` could never sign in.
//!
//! So `max_age=0` takes **the `prompt=login` path and no path of its own**:
//! the outbound leg always interacts (`reauth=1`, [`Reason::PromptAsked`]), and
//! the return leg — whose session the hop itself just created — proceeds to a
//! code whose `auth_time` is that new authentication. A forged return-leg
//! marker is `login_required`, exactly as it is for `prompt=login`.
//! `prompt=none` with `max_age=0` is `login_required` (it can never be
//! satisfied without interaction; not `invalid_request`, because `max_age` is
//! not a `prompt` value and the parse treats them as independent).
//!
//! Positive values keep `elapsed >= max_age` (floored whole seconds, no
//! leeway): one instant stricter than the clause, harmless, and pinned by the
//! Basic OP module `oidcc-max-age-1`. An unmet positive `max_age` on the return
//! leg is still `login_required`.
//!
//! # W5's cosmetic four are not here
//!
//! `login_hint`, `display`, `ui_locales` and `claims_locales` are carried on
//! the same [`AuthnRequestParams`] bundle this module reads, and this module
//! reads none of them. That is deliberate and it is the whole of their design:
//! they change how a page *looks*, so there is no [`Outcome`] they could
//! select. Threading them through [`evaluate`] to reach the login redirect
//! would give the honour lane's one security decision four inputs that cannot
//! affect it, and would put a relying-party-controlled string inside the
//! function whose job is to decide whether to mint a code.
//!
//! Instead they are assembled by [`crate::login_hop::Cosmetic::from_params`],
//! at the point the redirect is built, from the same bundle — so they reach
//! the page without ever having been in scope where the decision was made. A
//! test below pins the consequence: setting all four to anything at all leaves
//! every `Outcome` in this module identical.

use chrono::{DateTime, Utc};
use uuid::Uuid;

use axiam_core::models::session::Amr;

use crate::acr::{Acr, acr_for, report_acr};
use crate::authn_params::{AuthnRequestParams, Prompt};
use crate::error::OAuth2Error;
use crate::logout::IdTokenHint;

/// The first leg of this authorization request, as the server recorded it when
/// it sent the browser to the sign-in page (H-009).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FirstLeg {
    /// When the browser was sent away.
    pub created_at: DateTime<Utc>,
    /// Whether the sign-in page was told to authenticate the user afresh.
    pub reauthenticate: bool,
}

/// Everything [`evaluate`] is allowed to see.
///
/// A struct rather than eight positional arguments because two of them are
/// `Option<DateTime>`-shaped and one is a bare `bool`; a call site that
/// transposed them would still compile.
#[derive(Debug, Clone, Copy)]
pub struct Request<'a> {
    /// The parsed bundle, from whichever carrier delivered it.
    pub params: &'a AuthnRequestParams,
    /// When the end user authenticated, from the session behind this request.
    /// `None` when no session row could be read at all — which is the strict
    /// state, not an error: nothing can be asserted about an authentication
    /// that cannot be found.
    pub auth_time: Option<DateTime<Utc>>,
    /// What that authentication proved.
    pub amr: &'a [Amr],
    /// The subject this request is acting for.
    pub subject: Uuid,
    /// The client the request is for — the `aud` an `id_token_hint` must name.
    pub client_id: &'a str,
    /// The decoded `id_token_hint`, when there was one and it verified.
    ///
    /// `None` covers both "no hint was sent" and "a hint was sent and did not
    /// verify"; [`AuthnRequestParams::id_token_hint`] distinguishes them, and
    /// a hint that was sent and did not verify is treated as naming somebody
    /// else (OIDC Core §3.1.2.1 asks for an error, preferably `login_required`,
    /// rather than for the hint to be dropped).
    pub id_token_hint: Option<&'a IdTokenHint>,
    /// Whether this request carries [`crate::login_hop::LOGIN_HOP_MARKER`],
    /// i.e. has already been through the login page once.
    pub return_leg: bool,
    /// The record behind that marker, when it names a live one of this tenant,
    /// client and browser. `None` for a marker that proves nothing.
    pub first_leg: Option<FirstLeg>,
    /// The clock. A parameter so that freshness is testable without sleeping.
    pub now: DateTime<Utc>,
}

/// Why an interaction is being asked for. Logged, never sent to the RP.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    /// `prompt=login`, `prompt=select_account` or `prompt=consent`.
    PromptAsked,
    /// The session is older than `max_age` — or there is no session.
    MaxAgeExceeded,
    /// `id_token_hint` names a different subject, a different client, or did
    /// not verify — or `claims.id_token.sub` names a value that is not this
    /// subject (P23W1-11). The two are one reason because they are one
    /// request: "the token must be for this end user".
    HintMismatch,
    /// The requested authentication context class is not satisfied.
    AcrUnsatisfied,
    /// W7 — the request asks for a GDPR-sensitive scope (`address`, `phone`)
    /// that this end user has not consented to release to this client.
    ///
    /// The one variant this enum carries that [`evaluate`] never produces:
    /// consent needs a database read, so `crate::sensitive` decides it and
    /// `crate::authorize` raises it. It lives here anyway because it is the
    /// same kind of thing as the other four — a reason the browser is being
    /// sent to a first-party page before a code exists — and the caller that
    /// renders the hop should have one exhaustive match, not two.
    ///
    /// It is also the only reason that is **not** a reason to distrust the
    /// current session: the end user is signed in, and the question is what
    /// they are willing to hand over. The redirect it produces therefore does
    /// not carry `reauth`, unlike every other reason here.
    ConsentRequired,
}

impl Reason {
    /// Whether a hop for this reason should tell the sign-in page not to trust
    /// what the browser already holds.
    ///
    /// True for the four authentication reasons — `prompt=login`, an
    /// unsatisfiable `max_age`, a step-up, an `id_token_hint` naming somebody
    /// else — because reusing the current session would return the same
    /// unsatisfying session and the loop guard would have to catch it.
    ///
    /// False for [`Self::ConsentRequired`], and this is the whole reason the
    /// method exists rather than the `true` the caller used to pass
    /// unconditionally: signing the user in again does not answer a question
    /// about consent, and making them re-enter a password to say yes to
    /// releasing a postal address is a dark pattern with a spec citation
    /// attached.
    pub fn requires_reauthentication(self) -> bool {
        !matches!(self, Self::ConsentRequired)
    }
}

/// A login hop this evaluation is asking the caller to perform.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Interaction {
    /// The single factor the sign-in page must demand, when the reason for the
    /// hop is an unsatisfied ACR.
    ///
    /// At most one value, and it is a member of the closed vocabulary — the
    /// page never chooses an authentication context class, it only learns
    /// which factor to insist on.
    pub required_acr: Option<Acr>,
    /// What produced the hop.
    pub reason: Reason,
}

/// What the honour lane decided.
#[derive(Debug)]
pub enum Outcome {
    /// Issue a code. `acr` is the value to record on it, `None` when there is
    /// no session evidence to speak for.
    Proceed {
        /// The `acr` claim this authorization earns, already filtered through
        /// [`report_acr`] so it can only name a class the session satisfies.
        acr: Option<&'static str>,
    },
    /// Send the browser through the login hop.
    Interact(Interaction),
    /// Answer the relying party with a terminal error.
    Refuse(OAuth2Error),
}

/// Decide what an authorization request on the honour lane earns.
///
/// Callers must have refused a malformed bundle
/// ([`AuthnRequestParams::parse_error`]) before reaching here: this function
/// reads meanings, and a value that has no meaning is `invalid_request` at the
/// gate rather than a decision here.
///
/// # `prompt=consent` (a W4 decision that W7 supersedes)
///
/// Plan §4.2 sends `prompt=consent` to a first-party consent screen that G8
/// (wave W7) renders. That screen does not exist yet, and the two available
/// answers were *ignore it* — the silent downgrade this whole lane exists to
/// prevent, so not an option — or refuse with `interaction_required`.
///
/// W4 treats it as `login` instead, and the argument is that refusing buys no
/// security property while costing the lane its adopters. OIDC Core §3.1.2.1
/// says of `consent` that the server "SHOULD prompt the End-User for consent",
/// leaving the OP to choose the ceremony; a fresh credential check *is* an
/// interaction, performed by the user, in front of a page naming this
/// deployment, before any code is issued. Nothing is asserted about it — there
/// is no consent claim to be false, and no consent-gated data exists to be
/// released without one until W7 defines the sensitive scopes. Meanwhile
/// `interaction_required` would make the honour lane unusable for every
/// relying party whose library sends `prompt=consent` by reflex, and an
/// operator who cannot adopt `honour` keeps `ignore` — where `max_age` and
/// `prompt=none` are dropped silently too. W7 replaces the ceremony behind the
/// same redirect and no relying party has to change.
pub fn evaluate(req: Request<'_>) -> Outcome {
    let params = req.params;
    let has_session = req.auth_time.is_some();
    let achieved = acr_for(req.amr);

    // What the relying party asked about the authentication context class.
    // `claims.id_token.acr` wins over `acr_values` when it names values, per
    // OIDC Core §5.5.1.1 — it is the form that can be *essential*, and an RP
    // that sent both said the specific thing in the specific place.
    let acr_essential = params.claims_acr.as_ref().is_some_and(|c| c.essential);
    let wanted: &[String] = match params.claims_acr.as_ref() {
        Some(c) if !c.values.is_empty() => &c.values,
        _ => &params.acr_values,
    };
    let acr_requested = params.claims_acr.is_some() || !params.acr_values.is_empty();

    // Satisfied when nothing was asked; when something was asked with no
    // constraint, satisfied by having any evidence at all to report; otherwise
    // by the achieved class covering one of the values named.
    let acr_satisfied = if !acr_requested {
        true
    } else if wanted.is_empty() {
        has_session
    } else {
        has_session
            && wanted
                .iter()
                .filter_map(|v| Acr::from_wire(v))
                .any(|required| achieved.satisfies(required))
    };

    // `max_age`: whole seconds, floored, never in the relying party's favour.
    // No session is "infinitely old" rather than "unconstrained".
    //
    // D-14: `max_age=0` is `prompt=login`, so it is not a freshness *test* at
    // all (it would fail on the return leg, `0 >= 0`); it is folded into
    // `asked_for_interaction` below and shares every rule of that path.
    let max_age_is_login = params.max_age == Some(0);
    let max_age_unmet = match params.max_age {
        None | Some(0) => false,
        Some(limit) => match req.auth_time {
            None => true,
            Some(at) => elapsed_secs(req.now, at) >= limit,
        },
    };

    // `id_token_hint`: present means it must name *this* subject and *this*
    // client. A hint that failed to verify arrives as `None` and is a mismatch
    // — never a hint that is quietly dropped.
    let hint_mismatch = params.id_token_hint.is_some()
        && !req.id_token_hint.is_some_and(|hint| {
            hint.subject_id == Some(req.subject) && hint.client_id == req.client_id
        });

    // `claims.id_token.sub` with a value (OIDC Core §5.5.1; P23W1-11, #520):
    // a positive answer only for that subject. Compared as the string the ID
    // token's `sub` carries (`subject_types_supported: ["public"]`, the user's
    // id), case-sensitively as §5.7 has it. It is the hint's twin, so it is
    // answered the way a mismatched hint is: an interaction on the first leg
    // (the browser may sign in as the named user), `login_required` once that
    // interaction has happened or under `prompt=none` — never a token for
    // somebody else. An anonymous browser never reaches this function: it is
    // sent to sign in first, so the value is only ever compared against an
    // authenticated subject and steers nothing before that.
    let sub_mismatch =
        !params.claims_sub.is_empty() && !params.claims_sub.contains(&req.subject.to_string());

    // `demands_fresh_authentication` is `max_age_is_login || prompt ∋ login`:
    // the predicate the login hop's re-authentication marker reads too (#835,
    // D-N28), so the page and this decision cannot disagree about a spelling.
    let asked_for_interaction = params.asks_for_interaction();
    let select_account = params.prompt.contains(&Prompt::SelectAccount);

    // The value the code would carry, if a code is issued. Computed once so
    // that every `Proceed` below reports the same thing, and only ever from
    // `achieved` — see `crate::acr` for why that is the whole defence.
    let reported = has_session.then(|| report_acr(achieved, wanted));

    if params.prompt.contains(&Prompt::None) {
        // `prompt=none` is exclusive (the parser refuses it combined with
        // anything else), so no interaction was also asked for. Nothing below
        // may interact, and a request that already has is refused.
        if req.return_leg {
            return Outcome::Refuse(OAuth2Error::LoginRequired(
                "prompt=none was requested, but this authorization request has already been \
                 through the sign-in page; a silent authorization cannot follow an interactive \
                 one"
                .into(),
            ));
        }
        if hint_mismatch {
            return Outcome::Refuse(OAuth2Error::LoginRequired(
                "the id_token_hint names a different end user or a different client than the \
                 session this request arrives with"
                    .into(),
            ));
        }
        if sub_mismatch {
            return Outcome::Refuse(OAuth2Error::LoginRequired(
                "claims.id_token.sub names a different end user than the session this request \
                 arrives with"
                    .into(),
            ));
        }
        if max_age_unmet {
            return Outcome::Refuse(OAuth2Error::LoginRequired(
                "the authentication behind this session is older than the requested max_age, \
                 and prompt=none forbids asking the end user to authenticate again"
                    .into(),
            ));
        }
        if max_age_is_login {
            // D-14: `max_age=0` is `prompt=login`, which `prompt=none` forbids.
            return Outcome::Refuse(OAuth2Error::LoginRequired(
                "max_age=0 asks the end user to authenticate again, and prompt=none forbids \
                 asking the end user to do anything"
                    .into(),
            ));
        }
        if !acr_satisfied && acr_essential {
            return Outcome::Refuse(OAuth2Error::UnmetAuthenticationRequirements(
                "the requested authentication context class is essential and this session does \
                 not satisfy it, and prompt=none forbids a step-up"
                    .into(),
            ));
        }
        // A voluntary ACR that is not satisfied cannot be stepped up under
        // `prompt=none`, so the class actually achieved is reported. That is
        // the disappointing answer and the true one.
        return Outcome::Proceed { acr: reported };
    }

    let unmet =
        hint_mismatch || sub_mismatch || max_age_unmet || !acr_satisfied || asked_for_interaction;
    if !unmet {
        return Outcome::Proceed { acr: reported };
    }

    if !req.return_leg {
        let reason = if hint_mismatch || sub_mismatch {
            Reason::HintMismatch
        } else if max_age_unmet {
            Reason::MaxAgeExceeded
        } else if !acr_satisfied {
            Reason::AcrUnsatisfied
        } else {
            Reason::PromptAsked
        };
        // The page is told which factor to demand, and only when an ACR is
        // what is missing. It is the strongest class the RP named that AXIAM
        // implements — asking for less would not satisfy the request, and
        // there is nothing to ask for beyond the vocabulary.
        let required_acr = (!acr_satisfied)
            .then(|| wanted.iter().filter_map(|v| Acr::from_wire(v)).max())
            .flatten();
        return Outcome::Interact(Interaction {
            required_acr,
            reason,
        });
    }

    // The return leg: one interaction has happened and did not produce what
    // was asked for. Whatever is still unmet is answered rather than retried.
    if hint_mismatch {
        return Outcome::Refuse(if select_account {
            OAuth2Error::AccountSelectionRequired(
                "the end user who signed in is not the one the id_token_hint names".into(),
            )
        } else {
            OAuth2Error::LoginRequired(
                "the end user who signed in is not the one the id_token_hint names".into(),
            )
        });
    }
    if sub_mismatch {
        return Outcome::Refuse(if select_account {
            OAuth2Error::AccountSelectionRequired(
                "the end user who signed in is not the one claims.id_token.sub names".into(),
            )
        } else {
            OAuth2Error::LoginRequired(
                "the end user who signed in is not the one claims.id_token.sub names".into(),
            )
        });
    }
    if max_age_unmet {
        return Outcome::Refuse(OAuth2Error::LoginRequired(
            "the sign-in did not produce an authentication newer than the requested max_age".into(),
        ));
    }
    if asked_for_interaction && !interaction_happened(&req) {
        return Outcome::Refuse(OAuth2Error::LoginRequired(
            "the interaction this authorization request asks for did not take place: no sign-in \
             later than the request, in the browser that made it, was recorded"
                .into(),
        ));
    }
    if !acr_satisfied && acr_essential {
        return Outcome::Refuse(OAuth2Error::UnmetAuthenticationRequirements(
            "the end user did not complete an authentication satisfying the essential \
             authentication context class this request requires"
                .into(),
        ));
    }
    // What is left is voluntary: an `acr_values` preference the step-up did
    // not meet (the end user declined the second factor, or has none), or a
    // `prompt` whose interaction has now happened. A token is issued, carrying
    // the class that was actually achieved.
    Outcome::Proceed { acr: reported }
}

/// Did the interaction a return leg claims take place? (H-009)
///
/// Only the record of the first leg can say so, and only for an authentication
/// **later** than the record. The one exception is a question
/// (`prompt=consent`, `prompt=select_account`) put to a browser that held no
/// session ([`FirstLeg::reauthenticate`] is false): the session it comes back
/// with was established by the hop, and a provider may truthfully report that
/// the user authenticated earlier (D-N28).
fn interaction_happened(req: &Request<'_>) -> bool {
    let Some(leg) = req.first_leg else {
        return false;
    };
    let needs_a_later_one = leg.reauthenticate || req.params.demands_fresh_authentication();
    !needs_a_later_one || req.auth_time.is_some_and(|at| at > leg.created_at)
}

/// Whole seconds between an authentication and now, never negative.
///
/// A clock that ran backwards (or an upstream provider asserting an
/// authentication instant slightly in the future) yields `0` rather than a
/// wrapped value: the session then reads as brand new, which is the *only*
/// direction that cannot manufacture a refusal out of a clock error.
fn elapsed_secs(now: DateTime<Utc>, authenticated_at: DateTime<Utc>) -> u64 {
    let secs = (now - authenticated_at).num_seconds();
    u64::try_from(secs).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authn_params::RawAuthnParams;
    use crate::oidc::{ACR_MULTI_FACTOR, ACR_SINGLE_FACTOR};

    const CLIENT: &str = "oa_honour";

    fn params(raw: RawAuthnParams<'_>) -> AuthnRequestParams {
        AuthnRequestParams::parse(&raw)
    }

    struct Fixture {
        subject: Uuid,
        now: DateTime<Utc>,
    }

    impl Fixture {
        fn new() -> Self {
            Self {
                subject: Uuid::new_v4(),
                now: Utc::now(),
            }
        }

        fn request<'a>(
            &'a self,
            params: &'a AuthnRequestParams,
            age_secs: i64,
            amr: &'a [Amr],
        ) -> Request<'a> {
            Request {
                params,
                auth_time: Some(self.now - chrono::Duration::seconds(age_secs)),
                amr,
                subject: self.subject,
                client_id: CLIENT,
                id_token_hint: None,
                return_leg: false,
                first_leg: None,
                now: self.now,
            }
        }

        /// The record of a first leg `age_secs` ago that told the sign-in page
        /// to authenticate afresh.
        fn left(&self, age_secs: i64) -> Option<FirstLeg> {
            Some(FirstLeg {
                created_at: self.now - chrono::Duration::seconds(age_secs),
                reauthenticate: true,
            })
        }
    }

    fn proceeds(outcome: &Outcome) -> Option<Option<&'static str>> {
        match outcome {
            Outcome::Proceed { acr } => Some(*acr),
            _ => None,
        }
    }

    fn refusal_code(outcome: &Outcome) -> &'static str {
        match outcome {
            Outcome::Refuse(e) => e.error_code(),
            other => panic!("expected a refusal, got {other:?}"),
        }
    }

    fn interaction(outcome: &Outcome) -> Interaction {
        match outcome {
            Outcome::Interact(i) => *i,
            other => panic!("expected an interaction, got {other:?}"),
        }
    }

    /// A request that asks for nothing gets a code, and the `acr` it earns is
    /// the class its session achieved.
    #[test]
    fn an_empty_bundle_proceeds_and_still_reports_what_happened() {
        let f = Fixture::new();
        let p = params(RawAuthnParams::default());
        let out = evaluate(f.request(&p, 60, &[Amr::Pwd]));
        assert_eq!(proceeds(&out), Some(Some(ACR_SINGLE_FACTOR)));
    }

    /// With no session row behind the request there is nothing to report, and
    /// no `acr` is invented for it.
    #[test]
    fn a_request_with_no_session_evidence_reports_no_acr() {
        let f = Fixture::new();
        let p = params(RawAuthnParams::default());
        let mut req = f.request(&p, 0, &[]);
        req.auth_time = None;
        assert_eq!(proceeds(&evaluate(req)), Some(None));
    }

    // ---- T2.1 / T2.2 / T2.3 — max_age ------------------------------------

    /// **T2.1 (rewritten by D-14).** `max_age=0` is `prompt=login`: whatever
    /// the session's age, the outbound leg interacts for the same reason
    /// `prompt=login` does and demands no particular factor, and the return
    /// leg — the session the hop just created — proceeds to a code.
    #[test]
    fn t2_1_max_age_zero_interacts_and_then_proceeds_exactly_as_prompt_login_does() {
        let f = Fixture::new();
        let p = params(RawAuthnParams {
            max_age: Some("0"),
            ..Default::default()
        });
        for age in [0, 1, 3600] {
            let out = evaluate(f.request(&p, age, &[Amr::Pwd]));
            assert_eq!(
                interaction(&out).reason,
                Reason::PromptAsked,
                "a {age}s-old session must be asked to sign in again for max_age=0"
            );
            assert_eq!(interaction(&out).required_acr, None);

            let mut back = f.request(&p, 0, &[Amr::Pwd]);
            back.return_leg = true;
            back.first_leg = f.left(30);
            assert!(
                proceeds(&evaluate(back)).is_some(),
                "the sign-in max_age=0 asked for has happened; a refusal would make \
                 max_age=0 unusable"
            );
        }
        // No session at all is still an interaction, not a refusal.
        let mut anonymous = f.request(&p, 0, &[]);
        anonymous.auth_time = None;
        assert_eq!(
            interaction(&evaluate(anonymous)).reason,
            Reason::PromptAsked
        );
    }

    /// D-14's drift guard: `max_age=0` and `prompt=login` are the same decision
    /// at every age, on both legs, with and without a session, beside other
    /// requirements. If one is ever changed without the other, this fails.
    #[test]
    fn max_age_zero_and_prompt_login_cannot_drift_apart() {
        let f = Fixture::new();
        let zero = params(RawAuthnParams {
            max_age: Some("0"),
            ..Default::default()
        });
        let login = params(RawAuthnParams {
            prompt: Some("login"),
            ..Default::default()
        });
        let zero_mfa = params(RawAuthnParams {
            max_age: Some("0"),
            acr_values: Some(ACR_MULTI_FACTOR),
            ..Default::default()
        });
        let login_mfa = params(RawAuthnParams {
            prompt: Some("login"),
            acr_values: Some(ACR_MULTI_FACTOR),
            ..Default::default()
        });
        for (a, b) in [(&zero, &login), (&zero_mfa, &login_mfa)] {
            for age in [0, 1, 3600] {
                for amr in [&[Amr::Pwd][..], &[Amr::Pwd, Amr::Otp, Amr::Mfa][..]] {
                    for (return_leg, first_leg) in [(false, None), (true, None), (true, f.left(30))]
                    {
                        for session in [true, false] {
                            let make = |p| {
                                let mut r = f.request(p, age, amr);
                                r.return_leg = return_leg;
                                r.first_leg = first_leg;
                                if !session {
                                    r.auth_time = None;
                                }
                                r
                            };
                            assert_eq!(
                                format!("{:?}", evaluate(make(a))),
                                format!("{:?}", evaluate(make(b))),
                                "age={age} return_leg={return_leg} first_leg={first_leg:?} session={session}"
                            );
                        }
                    }
                }
            }
        }
    }

    /// D-14: `max_age=0` under `prompt=none` is `login_required` — it can never
    /// be satisfied without the interaction `prompt=none` forbids — on either
    /// leg and with or without a session. (Not `invalid_request`: `max_age` is
    /// not a `prompt` value, so the parse does not reject the pair; the
    /// evaluation does.)
    #[test]
    fn max_age_zero_under_prompt_none_is_login_required() {
        let f = Fixture::new();
        let p = params(RawAuthnParams {
            prompt: Some("none"),
            max_age: Some("0"),
            ..Default::default()
        });
        assert!(p.parse_error().is_none());
        for age in [0, 1, 3600] {
            for return_leg in [false, true] {
                let mut req = f.request(&p, age, &[Amr::Pwd]);
                req.return_leg = return_leg;
                assert_eq!(refusal_code(&evaluate(req)), "login_required");
            }
        }
        let mut anonymous = f.request(&p, 0, &[]);
        anonymous.auth_time = None;
        assert_eq!(refusal_code(&evaluate(anonymous)), "login_required");
    }

    /// Positive values keep `>=`, and an unmet one is still answered on the
    /// return leg rather than looped — the half of the old rule D-14 keeps.
    #[test]
    fn a_positive_max_age_that_the_sign_in_did_not_meet_is_still_login_required() {
        let f = Fixture::new();
        let p = params(RawAuthnParams {
            max_age: Some("60"),
            ..Default::default()
        });
        let mut req = f.request(&p, 3600, &[Amr::Pwd]);
        req.return_leg = true;
        assert_eq!(refusal_code(&evaluate(req)), "login_required");

        // `>=`: a session exactly `max_age` old is already too old.
        let out = evaluate(f.request(&p, 60, &[Amr::Pwd]));
        assert_eq!(interaction(&out).reason, Reason::MaxAgeExceeded);
    }

    /// **T2.2.** A session older than `max_age` is stepped through the login
    /// hop; the reauthenticated return leg proceeds.
    #[test]
    fn t2_2_an_expired_max_age_reauthenticates_and_then_proceeds() {
        let f = Fixture::new();
        let p = params(RawAuthnParams {
            max_age: Some("1"),
            ..Default::default()
        });
        assert_eq!(
            interaction(&evaluate(f.request(&p, 2, &[Amr::Pwd]))).reason,
            Reason::MaxAgeExceeded
        );

        // The reauthentication produced a fresh session; the return leg is
        // satisfied by it.
        let mut fresh = f.request(&p, 0, &[Amr::Pwd]);
        fresh.return_leg = true;
        assert!(proceeds(&evaluate(fresh)).is_some());
    }

    /// **T2.3.** A `max_age` the session already satisfies asks for nothing.
    #[test]
    fn t2_3_a_satisfied_max_age_is_invisible() {
        let f = Fixture::new();
        for limit in ["10000", "15000"] {
            let p = params(RawAuthnParams {
                max_age: Some(limit),
                ..Default::default()
            });
            assert!(
                proceeds(&evaluate(f.request(&p, 30, &[Amr::Pwd]))).is_some(),
                "max_age={limit} over a 30s-old session"
            );
        }
    }

    /// A session that cannot be read is infinitely old, not unconstrained.
    #[test]
    fn max_age_against_no_session_at_all_is_unmet() {
        let f = Fixture::new();
        let p = params(RawAuthnParams {
            max_age: Some("3600"),
            ..Default::default()
        });
        let mut req = f.request(&p, 0, &[]);
        req.auth_time = None;
        assert_eq!(
            interaction(&evaluate(req)).reason,
            Reason::MaxAgeExceeded,
            "no evidence of an authentication cannot satisfy a freshness bound"
        );
    }

    /// A clock that ran backwards must not manufacture a refusal.
    #[test]
    fn an_authentication_instant_in_the_future_reads_as_zero_seconds_old() {
        let f = Fixture::new();
        let p = params(RawAuthnParams {
            max_age: Some("60"),
            ..Default::default()
        });
        let mut req = f.request(&p, 0, &[Amr::Pwd]);
        req.auth_time = Some(f.now + chrono::Duration::seconds(30));
        assert!(proceeds(&evaluate(req)).is_some());
    }

    // ---- T1.* — prompt ----------------------------------------------------

    /// **T1.1 / T1.7.** `prompt=none` with nothing to go on is refused, never
    /// redirected to a sign-in page.
    #[test]
    fn t1_1_prompt_none_without_a_usable_session_is_login_required() {
        let f = Fixture::new();
        let p = params(RawAuthnParams {
            prompt: Some("none"),
            max_age: Some("60"),
            ..Default::default()
        });
        let mut req = f.request(&p, 0, &[]);
        req.auth_time = None;
        assert_eq!(refusal_code(&evaluate(req)), "login_required");
    }

    /// **T1.2.** `prompt=none` with a session that satisfies the request is a
    /// code, and no interaction of any kind.
    #[test]
    fn t1_2_prompt_none_with_a_satisfying_session_proceeds() {
        let f = Fixture::new();
        let p = params(RawAuthnParams {
            prompt: Some("none"),
            max_age: Some("3600"),
            ..Default::default()
        });
        assert!(proceeds(&evaluate(f.request(&p, 5, &[Amr::Pwd]))).is_some());
    }

    /// `prompt=none` on a request that has already been through the login page
    /// is refused: the interaction it forbade has happened.
    ///
    /// This is what makes the pushed-request carrier safe. A `prompt=none`
    /// inside a PAR handle cannot be read until the handle is consumed, which
    /// is after the hop — so the marker, not the parameter, is what stops a
    /// code being issued behind an interaction the RP forbade.
    #[test]
    fn prompt_none_on_a_return_leg_is_refused_however_good_the_session_is() {
        let f = Fixture::new();
        let p = params(RawAuthnParams {
            prompt: Some("none"),
            ..Default::default()
        });
        let mut req = f.request(&p, 0, &[Amr::Pwd, Amr::Mfa]);
        req.return_leg = true;
        assert_eq!(refusal_code(&evaluate(req)), "login_required");
    }

    /// **T1.5.** `prompt=login` always interacts, however fresh the session.
    #[test]
    fn t1_5_prompt_login_always_interacts() {
        let f = Fixture::new();
        let p = params(RawAuthnParams {
            prompt: Some("login"),
            ..Default::default()
        });
        let out = evaluate(f.request(&p, 0, &[Amr::Pwd]));
        assert_eq!(interaction(&out).reason, Reason::PromptAsked);
        assert_eq!(
            interaction(&out).required_acr,
            None,
            "a prompt=login hop demands no particular factor"
        );

        // …and the interaction it produced satisfies it.
        let mut back = f.request(&p, 0, &[Amr::Pwd]);
        back.return_leg = true;
        back.first_leg = f.left(30);
        assert!(proceeds(&evaluate(back)).is_some());
    }

    /// `select_account` is handled as `login` (plan §4.2): in a
    /// single-account SPA a fresh sign-in *is* the account picker.
    #[test]
    fn select_account_is_handled_as_login() {
        let f = Fixture::new();
        let p = params(RawAuthnParams {
            prompt: Some("select_account"),
            ..Default::default()
        });
        assert_eq!(
            interaction(&evaluate(f.request(&p, 0, &[Amr::Pwd]))).reason,
            Reason::PromptAsked
        );
    }

    /// …and it is what turns a surviving hint mismatch into
    /// `account_selection_required` rather than `login_required`: the user did
    /// sign in, just not as the account the relying party named.
    #[test]
    fn select_account_names_the_account_when_a_hint_still_does_not_match() {
        let f = Fixture::new();
        let p = params(RawAuthnParams {
            prompt: Some("select_account"),
            id_token_hint: Some("ey.a.b"),
            ..Default::default()
        });
        let mut req = f.request(&p, 0, &[Amr::Pwd]);
        req.return_leg = true;
        assert_eq!(refusal_code(&evaluate(req)), "account_selection_required");

        // Without `select_account` the same state is `login_required`.
        let p = params(RawAuthnParams {
            id_token_hint: Some("ey.a.b"),
            ..Default::default()
        });
        let mut req = f.request(&p, 0, &[Amr::Pwd]);
        req.return_leg = true;
        assert_eq!(refusal_code(&evaluate(req)), "login_required");
    }

    /// The W4 seam: `prompt=consent` is an interaction, not a no-op, until W7
    /// has a screen to render. See this function's docs for the argument.
    #[test]
    fn prompt_consent_interacts_rather_than_being_ignored() {
        let f = Fixture::new();
        let p = params(RawAuthnParams {
            prompt: Some("consent"),
            ..Default::default()
        });
        assert_eq!(
            interaction(&evaluate(f.request(&p, 0, &[Amr::Pwd]))).reason,
            Reason::PromptAsked
        );
        let mut back = f.request(&p, 0, &[Amr::Pwd]);
        back.return_leg = true;
        back.first_leg = f.left(30);
        assert!(
            proceeds(&evaluate(back)).is_some(),
            "the ceremony has happened; a second one would be a loop"
        );
    }

    /// **H-009.** What a return leg of a demanded interaction needs, for every
    /// value that demands one: the record of the first leg, and an
    /// authentication later than it. Everything else is `login_required` and
    /// never a second hop.
    #[test]
    fn h009_a_demanded_interaction_needs_the_record_and_a_later_authentication() {
        let f = Fixture::new();
        for raw in [
            RawAuthnParams {
                prompt: Some("login"),
                ..Default::default()
            },
            RawAuthnParams {
                prompt: Some("consent"),
                ..Default::default()
            },
            RawAuthnParams {
                prompt: Some("select_account"),
                ..Default::default()
            },
            RawAuthnParams {
                max_age: Some("0"),
                ..Default::default()
            },
        ] {
            let p = params(raw);
            let back = |age_secs, first_leg| {
                let mut req = f.request(&p, age_secs, &[Amr::Pwd]);
                req.return_leg = true;
                req.first_leg = first_leg;
                evaluate(req)
            };
            assert_eq!(refusal_code(&back(0, None)), "login_required", "{p:?}");
            assert_eq!(refusal_code(&back(60, f.left(30))), "login_required");
            assert_eq!(
                refusal_code(&back(30, f.left(30))),
                "login_required",
                "the same instant is not later"
            );
            assert!(proceeds(&back(29, f.left(30))).is_some(), "{p:?}");

            // A session that cannot be read proves nothing.
            let mut unread = f.request(&p, 0, &[]);
            unread.auth_time = None;
            unread.return_leg = true;
            unread.first_leg = f.left(30);
            assert_eq!(refusal_code(&evaluate(unread)), "login_required");
        }
    }

    /// H-009 — a question put to a browser without a session is answered by
    /// the sign-in the hop produced, whenever the user authenticated upstream;
    /// a demand for a fresh authentication never is.
    #[test]
    fn h009_a_question_does_not_need_a_later_authentication() {
        let f = Fixture::new();
        let leg = Some(FirstLeg {
            created_at: f.now - chrono::Duration::seconds(30),
            reauthenticate: false,
        });
        for (prompt, admitted) in [
            ("select_account", true),
            ("consent", true),
            ("login", false),
            ("consent login", false),
        ] {
            let p = params(RawAuthnParams {
                prompt: Some(prompt),
                ..Default::default()
            });
            let mut req = f.request(&p, 3600, &[Amr::Pwd]);
            req.return_leg = true;
            req.first_leg = leg;
            assert_eq!(proceeds(&evaluate(req)).is_some(), admitted, "{prompt}");
        }
    }

    // ---- T1.* / M4 — id_token_hint ---------------------------------------

    fn hint(subject: Option<Uuid>, client_id: &str) -> IdTokenHint {
        IdTokenHint {
            session_id: None,
            client_id: client_id.to_owned(),
            subject_id: subject,
        }
    }

    #[test]
    fn a_matching_hint_asks_for_nothing() {
        let f = Fixture::new();
        let p = params(RawAuthnParams {
            id_token_hint: Some("ey.a.b"),
            ..Default::default()
        });
        let matching = hint(Some(f.subject), CLIENT);
        let mut req = f.request(&p, 0, &[Amr::Pwd]);
        req.id_token_hint = Some(&matching);
        assert!(proceeds(&evaluate(req)).is_some());
    }

    #[test]
    fn a_hint_for_another_subject_or_another_client_is_a_mismatch() {
        let f = Fixture::new();
        let p = params(RawAuthnParams {
            id_token_hint: Some("ey.a.b"),
            ..Default::default()
        });
        for wrong in [
            hint(Some(Uuid::new_v4()), CLIENT),
            hint(Some(f.subject), "oa_someone_else"),
            hint(None, CLIENT),
        ] {
            let mut req = f.request(&p, 0, &[Amr::Pwd]);
            req.id_token_hint = Some(&wrong);
            assert_eq!(
                interaction(&evaluate(req)).reason,
                Reason::HintMismatch,
                "{wrong:?}"
            );
        }
    }

    /// A hint that did not verify is a mismatch, not an absent hint. Dropping
    /// it would let an unsigned string turn a `prompt=none` refusal into a
    /// code.
    #[test]
    fn an_unverifiable_hint_is_treated_as_naming_somebody_else() {
        let f = Fixture::new();
        let p = params(RawAuthnParams {
            prompt: Some("none"),
            id_token_hint: Some("not-a-jwt"),
            ..Default::default()
        });
        let mut req = f.request(&p, 0, &[Amr::Pwd]);
        req.id_token_hint = None; // decoding failed
        assert_eq!(refusal_code(&evaluate(req)), "login_required");
    }

    // ---- P23W1-11 — claims.id_token.sub with a value ----------------------

    /// P23W1-11 (#520) — a `claims.id_token.sub` naming this subject asks for
    /// nothing; naming somebody else sends the browser to sign in (the request
    /// may be satisfied by authenticating *as* that user, OIDC Core §5.5.1),
    /// and once that has happened, or under `prompt=none`, it is refused —
    /// never a code for a different end user.
    #[test]
    fn p23w1_11_claims_id_token_sub_must_name_the_authenticated_subject() {
        let f = Fixture::new();
        let own = format!(r#"{{"id_token":{{"sub":{{"value":"{}"}}}}}}"#, f.subject);
        let p = params(RawAuthnParams {
            claims: Some(&own),
            ..Default::default()
        });
        assert!(proceeds(&evaluate(f.request(&p, 0, &[Amr::Pwd]))).is_some());
        let mut back = f.request(&p, 0, &[Amr::Pwd]);
        back.return_leg = true;
        assert!(proceeds(&evaluate(back)).is_some());

        // One of several values is enough.
        let among = format!(
            r#"{{"id_token":{{"sub":{{"values":["{}","{}"]}}}}}}"#,
            Uuid::new_v4(),
            f.subject
        );
        let p = params(RawAuthnParams {
            claims: Some(&among),
            ..Default::default()
        });
        assert!(proceeds(&evaluate(f.request(&p, 0, &[Amr::Pwd]))).is_some());

        // Somebody else — and the same id in another case, since `sub` is a
        // case-sensitive string (OIDC Core §5.7).
        for other in [
            Uuid::new_v4().to_string(),
            f.subject.to_string().to_uppercase(),
        ] {
            let doc = format!(r#"{{"id_token":{{"sub":{{"value":"{other}"}}}}}}"#);
            let p = params(RawAuthnParams {
                claims: Some(&doc),
                ..Default::default()
            });
            assert_eq!(
                interaction(&evaluate(f.request(&p, 0, &[Amr::Pwd]))).reason,
                Reason::HintMismatch,
                "{other}"
            );
            let mut back = f.request(&p, 0, &[Amr::Pwd]);
            back.return_leg = true;
            assert_eq!(refusal_code(&evaluate(back)), "login_required", "{other}");

            let silent =
                format!(r#"{{"id_token":{{"sub":{{"value":"{other}","essential":true}}}}}}"#);
            let p = params(RawAuthnParams {
                prompt: Some("none"),
                claims: Some(&silent),
                ..Default::default()
            });
            assert_eq!(
                refusal_code(&evaluate(f.request(&p, 0, &[Amr::Pwd]))),
                "login_required",
                "{other}"
            );

            let p = params(RawAuthnParams {
                prompt: Some("select_account"),
                claims: Some(&doc),
                ..Default::default()
            });
            let mut back = f.request(&p, 0, &[Amr::Pwd]);
            back.return_leg = true;
            assert_eq!(
                refusal_code(&evaluate(back)),
                "account_selection_required",
                "{other}"
            );
        }
    }

    /// P23W1-11 — a `sub` member with no value constrains nothing.
    #[test]
    fn p23w1_11_a_valueless_id_token_sub_changes_no_outcome() {
        let f = Fixture::new();
        for doc in [
            r#"{"id_token":{"sub":null}}"#,
            r#"{"id_token":{"sub":{"essential":true}}}"#,
        ] {
            let p = params(RawAuthnParams {
                claims: Some(doc),
                ..Default::default()
            });
            assert!(
                proceeds(&evaluate(f.request(&p, 0, &[Amr::Pwd]))).is_some(),
                "{doc}"
            );
        }
    }

    // ---- T3.* — acr -------------------------------------------------------

    /// **T3.1.** A request for MFA over a password session never produces an
    /// `acr` of MFA. It produces a step-up; and when the step-up does not
    /// happen (**T3.3**, the return leg), the token says what is true.
    #[test]
    fn t3_1_and_t3_3_an_unsatisfied_voluntary_acr_steps_up_then_tells_the_truth() {
        let f = Fixture::new();
        let p = params(RawAuthnParams {
            acr_values: Some(ACR_MULTI_FACTOR),
            ..Default::default()
        });
        let out = evaluate(f.request(&p, 0, &[Amr::Pwd]));
        assert_eq!(interaction(&out).reason, Reason::AcrUnsatisfied);
        assert_eq!(interaction(&out).required_acr, Some(Acr::MultiFactor));

        let mut declined = f.request(&p, 0, &[Amr::Pwd]);
        declined.return_leg = true;
        assert_eq!(
            proceeds(&evaluate(declined)),
            Some(Some(ACR_SINGLE_FACTOR)),
            "a declined step-up yields a token that says 1fa, never the mfa that was asked for"
        );
    }

    /// **T3.2.** An *essential* ACR that survives the step-up is refused, and
    /// never with a token.
    #[test]
    fn t3_2_an_unmet_essential_acr_is_refused() {
        let f = Fixture::new();
        let p = params(RawAuthnParams {
            claims: Some(
                r#"{"id_token":{"acr":{"essential":true,"values":["urn:axiam:acr:mfa"]}}}"#,
            ),
            ..Default::default()
        });
        assert_eq!(
            interaction(&evaluate(f.request(&p, 0, &[Amr::Pwd]))).reason,
            Reason::AcrUnsatisfied
        );

        let mut back = f.request(&p, 0, &[Amr::Pwd]);
        back.return_leg = true;
        assert_eq!(
            refusal_code(&evaluate(back)),
            "unmet_authentication_requirements"
        );
    }

    /// …and under `prompt=none`, where no step-up is possible, immediately.
    #[test]
    fn an_essential_acr_under_prompt_none_is_refused_without_a_hop() {
        let f = Fixture::new();
        let p = params(RawAuthnParams {
            prompt: Some("none"),
            claims: Some(
                r#"{"id_token":{"acr":{"essential":true,"values":["urn:axiam:acr:mfa"]}}}"#,
            ),
            ..Default::default()
        });
        assert_eq!(
            refusal_code(&evaluate(f.request(&p, 0, &[Amr::Pwd]))),
            "unmet_authentication_requirements"
        );
    }

    /// A voluntary ACR under `prompt=none` cannot be stepped up, so the
    /// request succeeds with the truthful class.
    #[test]
    fn a_voluntary_acr_under_prompt_none_proceeds_with_the_achieved_class() {
        let f = Fixture::new();
        let p = params(RawAuthnParams {
            prompt: Some("none"),
            acr_values: Some(ACR_MULTI_FACTOR),
            ..Default::default()
        });
        assert_eq!(
            proceeds(&evaluate(f.request(&p, 0, &[Amr::Pwd]))),
            Some(Some(ACR_SINGLE_FACTOR))
        );
    }

    /// **T3.4.** Most-preferred satisfied, in the relying party's order.
    #[test]
    fn t3_4_the_reported_class_follows_the_relying_partys_order() {
        let f = Fixture::new();
        let p = params(RawAuthnParams {
            acr_values: Some("urn:axiam:acr:1fa urn:axiam:acr:mfa"),
            ..Default::default()
        });
        assert_eq!(
            proceeds(&evaluate(f.request(&p, 0, &[Amr::Pwd, Amr::Otp, Amr::Mfa]))),
            Some(Some(ACR_SINGLE_FACTOR))
        );
    }

    /// A satisfied MFA request asks for no interaction and reports MFA.
    #[test]
    fn a_satisfied_acr_request_proceeds() {
        let f = Fixture::new();
        let p = params(RawAuthnParams {
            acr_values: Some(ACR_MULTI_FACTOR),
            ..Default::default()
        });
        assert_eq!(
            proceeds(&evaluate(f.request(&p, 0, &[Amr::Hwk, Amr::User]))),
            Some(Some(ACR_MULTI_FACTOR))
        );
    }

    /// `claims.id_token.acr` with no values is a request for the claim, not
    /// for a class: any session satisfies it, no session does not.
    #[test]
    fn an_unconstrained_acr_claim_request_needs_only_a_session() {
        let f = Fixture::new();
        let p = params(RawAuthnParams {
            claims: Some(r#"{"id_token":{"acr":{"essential":true}}}"#),
            ..Default::default()
        });
        assert!(proceeds(&evaluate(f.request(&p, 0, &[Amr::Pwd]))).is_some());

        let mut none = f.request(&p, 0, &[]);
        none.auth_time = None;
        assert_eq!(
            interaction(&evaluate(none)).reason,
            Reason::AcrUnsatisfied,
            "an essential acr claim cannot be produced without a session to produce it from"
        );
    }

    /// `claims.id_token.acr` outranks `acr_values` when it names values: it is
    /// the form that can be essential, and an RP that sent both said the
    /// specific thing in the specific place.
    #[test]
    fn the_claims_document_wins_over_acr_values_when_it_names_any() {
        let f = Fixture::new();
        let p = params(RawAuthnParams {
            acr_values: Some(ACR_SINGLE_FACTOR),
            claims: Some(r#"{"id_token":{"acr":{"value":"urn:axiam:acr:mfa"}}}"#),
            ..Default::default()
        });
        assert_eq!(
            interaction(&evaluate(f.request(&p, 0, &[Amr::Pwd]))).reason,
            Reason::AcrUnsatisfied,
            "the acr_values entry the session does satisfy must not mask the claims request"
        );
    }

    /// An RP asking only for classes AXIAM does not implement is answered with
    /// what it has, never with its own string — and is not stepped up for a
    /// class nobody could ever reach.
    #[test]
    fn a_request_for_an_unimplemented_class_cannot_produce_an_endless_step_up() {
        let f = Fixture::new();
        let p = params(RawAuthnParams {
            acr_values: Some("urn:example:acr:retina"),
            ..Default::default()
        });
        let out = evaluate(f.request(&p, 0, &[Amr::Pwd]));
        // One step-up is offered (the RP asked for something), with no factor
        // named — there is none to name.
        assert_eq!(interaction(&out).required_acr, None);

        let mut back = f.request(&p, 0, &[Amr::Pwd]);
        back.return_leg = true;
        assert_eq!(
            proceeds(&evaluate(back)),
            Some(Some(ACR_SINGLE_FACTOR)),
            "and it terminates with the truth rather than looping"
        );
    }

    /// Several unmet requirements at once are reported in a fixed order, so a
    /// log line names one cause rather than whichever branch ran first.
    #[test]
    fn the_reason_reported_is_the_most_specific_one() {
        let f = Fixture::new();
        let p = params(RawAuthnParams {
            prompt: Some("login"),
            max_age: Some("0"),
            acr_values: Some(ACR_MULTI_FACTOR),
            id_token_hint: Some("ey.a.b"),
            ..Default::default()
        });
        assert_eq!(
            interaction(&evaluate(f.request(&p, 0, &[Amr::Pwd]))).reason,
            Reason::HintMismatch
        );
    }
    /// **W5.** The cosmetic four ride on the same bundle and decide nothing.
    /// Every shape this module can answer with is unchanged by setting all
    /// four — including a hostile `ui_locales`, which is the value the plan
    /// most wants kept away from a decision.
    #[test]
    fn the_cosmetic_four_change_no_outcome() {
        use crate::authn_params::RawAuthnParams;

        let cosmetic_only = |base: RawAuthnParams<'static>| {
            let mut with = base;
            with.login_hint = Some("ada@example.com");
            with.display = Some("popup");
            with.ui_locales = Some("<img onerror=alert(1)> it");
            with.claims_locales = Some("it");
            (
                AuthnRequestParams::parse(&base),
                AuthnRequestParams::parse(&with),
            )
        };

        for base in [
            // Nothing asked: Proceed.
            RawAuthnParams::default(),
            // An interaction asked for: Interact.
            RawAuthnParams {
                prompt: Some("login"),
                ..Default::default()
            },
            // `max_age=0`, i.e. `prompt=login` (D-14): Interact, then Proceed.
            RawAuthnParams {
                max_age: Some("0"),
                ..Default::default()
            },
            // Silent authorization: Proceed or Refuse, never Interact.
            RawAuthnParams {
                prompt: Some("none"),
                ..Default::default()
            },
            // An essential class this session does not satisfy.
            RawAuthnParams {
                claims: Some(
                    r#"{"id_token":{"acr":{"essential":true,"value":"urn:axiam:acr:mfa"}}}"#,
                ),
                ..Default::default()
            },
        ] {
            let (without, with) = cosmetic_only(base);
            for return_leg in [false, true] {
                fn request<'a>(
                    params: &'a AuthnRequestParams,
                    amr: &'a [Amr],
                    return_leg: bool,
                ) -> Request<'a> {
                    Request {
                        params,
                        auth_time: Some(Utc::now() - chrono::Duration::seconds(30)),
                        amr,
                        subject: Uuid::nil(),
                        client_id: "oa_1",
                        id_token_hint: None,
                        return_leg,
                        first_leg: None,
                        now: Utc::now(),
                    }
                }
                let amr = [Amr::Pwd];
                assert_eq!(
                    format!("{:?}", evaluate(request(&without, &amr, return_leg))),
                    format!("{:?}", evaluate(request(&with, &amr, return_leg))),
                    "the cosmetic four moved an outcome (return_leg = {return_leg})"
                );
            }
        }
    }
}
