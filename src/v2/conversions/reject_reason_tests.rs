use super::*;
use prost::Message;

#[test]
fn invoke_failure_preserves_unknown_reject_reason() {
    // Failure with zero energy and a reject reason containing an unknown field (127).
    let response = InvokeInstanceResponse::decode(&[0x12, 7, 0x12, 0, 0x1a, 3, 0xfa, 7, 0][..])
        .expect("decode invocation response");
    let result = crate::types::smart_contracts::InvokeContractResult::try_from(response)
        .expect("convert invocation failure with an unknown reject reason");
    assert!(matches!(
        result,
        crate::types::smart_contracts::InvokeContractResult::Failure {
            reason: Upward::Unknown(()),
            ..
        }
    ));
}

#[test]
fn rejected_transaction_preserves_unknown_reject_reason() {
    let effects = AccountTransactionEffects {
        effect: Some(account_transaction_effects::Effect::None(
            account_transaction_effects::None {
                transaction_type: None,
                // An unrecognized oneof variant leaves the reject reason message empty.
                reject_reason: Some(RejectReason { reason: None }),
            },
        )),
    };
    let result = crate::types::AccountTransactionEffects::try_from(effects)
        .expect("convert transaction effects with an unknown reject reason");
    assert!(matches!(
        result,
        crate::types::AccountTransactionEffects::None {
            reject_reason: Upward::Unknown(()),
            ..
        }
    ));
}

#[test]
fn missing_reject_reason_is_an_error() {
    let response = InvokeInstanceResponse {
        result: Some(invoke_instance_response::Result::Failure(
            invoke_instance_response::Failure {
                used_energy: Some(Energy::default()),
                ..Default::default()
            },
        )),
    };
    assert!(crate::types::smart_contracts::InvokeContractResult::try_from(response).is_err());

    let effects = AccountTransactionEffects {
        effect: Some(account_transaction_effects::Effect::None(
            account_transaction_effects::None::default(),
        )),
    };
    assert!(crate::types::AccountTransactionEffects::try_from(effects).is_err());
}

#[test]
fn malformed_known_reject_reason_is_an_error() {
    let result = Upward::<crate::types::RejectReason>::try_from(RejectReason {
        reason: Some(reject_reason::Reason::InvalidAccountReference(
            AccountAddress::default(),
        )),
    });
    assert!(result.is_err());
}
