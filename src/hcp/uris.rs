//! The Trust Task type URIs the HCP Context Client sends, receives or reads, spelled as VTI's A9 demo transcript
//! spells them (`tests/fixtures/hcp/vta-a9/`). A request's answer is the same URI with `#response`; the next step's
//! `expects` names the request itself with `#request`.

/// Asks the VTA for a grant over the person's context (hcp/grants/request 0.1).
pub const GRANTS_REQUEST: &str = "https://trusttasks.org/spec/hcp/grants/request/0.1";
/// The VTA's answer carrying the grant and its token.
pub const GRANTS_REQUEST_RESPONSE: &str =
    "https://trusttasks.org/spec/hcp/grants/request/0.1#response";
/// The request as a next step's `expects` names it: resubmit this, on the same thread.
pub const GRANTS_REQUEST_REQUEST: &str =
    "https://trusttasks.org/spec/hcp/grants/request/0.1#request";

/// Reads entries under a grant's token (hcp/entries/query 0.1).
pub const ENTRIES_QUERY: &str = "https://trusttasks.org/spec/hcp/entries/query/0.1";
/// The VTA's answer: disclosures (or entries), the directives, and what was searched.
pub const ENTRIES_QUERY_RESPONSE: &str =
    "https://trusttasks.org/spec/hcp/entries/query/0.1#response";

/// Reads the grant the agent acts under, with the directives that apply to it (hcp/grants/read-own 0.1; HCP V1).
/// No VTI build serves it yet: its shapes are the registry bundle's (`tests/fixtures/hcp/bundles/SOURCE.json`).
pub const GRANTS_READ_OWN: &str = "https://trusttasks.org/spec/hcp/grants/read-own/0.1";
/// The VTA's answer: the grant and its directives.
pub const GRANTS_READ_OWN_RESPONSE: &str =
    "https://trusttasks.org/spec/hcp/grants/read-own/0.1#response";

/// Gives up the grant the agent acts under (hcp/grants/relinquish 0.1; HCP V1). As for read-own, the shapes are the
/// registry bundle's until VTI serves it.
pub const GRANTS_RELINQUISH: &str = "https://trusttasks.org/spec/hcp/grants/relinquish/0.1";
/// The VTA's answer: the empty object.
pub const GRANTS_RELINQUISH_RESPONSE: &str =
    "https://trusttasks.org/spec/hcp/grants/relinquish/0.1#response";

/// The VTA's notice that a grant was revoked, pushed to the VID the grant was issued to (hcp/grants/revoked 0.1).
pub const GRANTS_REVOKED: &str = "https://trusttasks.org/spec/hcp/grants/revoked/0.1";
/// The agent's acknowledgement of that notice, on the notice's thread.
pub const GRANTS_REVOKED_RESPONSE: &str =
    "https://trusttasks.org/spec/hcp/grants/revoked/0.1#response";

/// The Management Client's revoke (hcp/grants/revoke 0.1). The agent never sends it; it is named so the golden's
/// §10 can be read.
pub const GRANTS_REVOKE: &str = "https://trusttasks.org/spec/hcp/grants/revoke/0.1";

/// Sets a standing directive on the person's context (hcp/directives/set 0.1; A7, VTI #2956). Keyring sends it as
/// the governance client; the agent never does, and only meets the result in the `directives` of its answers. Named
/// so the fake VTA and the drift test can use it.
pub const DIRECTIVES_SET: &str = "https://trusttasks.org/spec/hcp/directives/set/0.1";
/// The VTA's answer: the directive as held, with its `directiveId`, `setBy` and `createdAt`.
pub const DIRECTIVES_SET_RESPONSE: &str =
    "https://trusttasks.org/spec/hcp/directives/set/0.1#response";

/// The VTA's word that a consent was granted (task-consent/granted 0.1). The agent checks it and does nothing more:
/// the grant itself comes only as the answer to a resubmitted request.
pub const TASK_CONSENT_GRANTED: &str = "https://trusttasks.org/spec/task-consent/granted/0.1";

/// A held request's next step: wait, then resubmit (trust-task-next-step 0.1).
pub const TRUST_TASK_NEXT_STEP: &str = "https://trusttasks.org/spec/trust-task-next-step/0.1";

/// Which tasks the VTA serves (trust-task-discovery 0.4). VTI admits it for an agent with no ACL entry.
pub const TRUST_TASK_DISCOVERY: &str = "https://trusttasks.org/spec/trust-task-discovery/0.4";
/// The VTA's answer: a `supportedTypes` list.
pub const TRUST_TASK_DISCOVERY_RESPONSE: &str =
    "https://trusttasks.org/spec/trust-task-discovery/0.4#response";

/// A refusal (trust-task-error 0.6).
pub const TRUST_TASK_ERROR: &str = "https://trusttasks.org/spec/trust-task-error/0.6";

/// The URI with any `#request` or `#response` fragment removed.
pub fn base(type_uri: &str) -> &str {
    type_uri.split_once('#').map_or(type_uri, |(b, _)| b)
}

/// The URI without its fragment and its version: `…/hcp/grants/revoked/0.2#response` → `…/hcp/grants/revoked`.
pub fn family(type_uri: &str) -> &str {
    let b = base(type_uri);
    b.rsplit_once('/').map_or(b, |(family, _version)| family)
}

/// Whether `type_uri` is an answer (`#response`) rather than a request or a push.
pub fn is_response(type_uri: &str) -> bool {
    type_uri.ends_with("#response")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_answer_is_its_request_with_the_response_fragment() {
        for (request, response) in [
            (GRANTS_REQUEST, GRANTS_REQUEST_RESPONSE),
            (ENTRIES_QUERY, ENTRIES_QUERY_RESPONSE),
            (GRANTS_REVOKED, GRANTS_REVOKED_RESPONSE),
            (GRANTS_READ_OWN, GRANTS_READ_OWN_RESPONSE),
            (GRANTS_RELINQUISH, GRANTS_RELINQUISH_RESPONSE),
            (DIRECTIVES_SET, DIRECTIVES_SET_RESPONSE),
        ] {
            assert_eq!(response, format!("{request}#response"));
            assert_eq!(base(response), request);
            assert!(is_response(response));
            assert!(!is_response(request));
        }
        assert_eq!(base(GRANTS_REQUEST_REQUEST), GRANTS_REQUEST);
        assert!(!is_response(GRANTS_REQUEST_REQUEST));
    }
}
