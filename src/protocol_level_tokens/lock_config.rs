use crate::v2::Upward;
use cbor::{CborDeserialize, CborSerialize};
use concordium_base::{
    common::{
        cbor::{
            self, value::Value, CborDecoder, CborEncoder, CborMapEncoder, CborMaybeKnown,
            CborSerializationError, CborSerializationResult,
        },
        types::TransactionTime,
        CborDeserialize, CborSerialize,
    },
    protocol_level_locks::{LockCapability, LockRecipients, LockVariant},
    protocol_level_tokens::{CborHolderAccount, RawCbor, TokenId},
};

/// Supported lock configuration versions, encoded as flat CBOR maps.
/// Decode as [`CborUpward<LockConfig>`](crate::v2::upward::CborUpward) to retain unknown versions.
#[derive(Debug, Clone, Eq, PartialEq)]
pub enum LockConfig {
    /// Version zero, which can contain unknown variants or capabilities.
    V0(LockConfigV0),
}

/// Version-zero lock configuration and effective permissions.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct LockConfigV0 {
    /// Variant specified at creation.
    pub variant: Upward<LockVariant, String>,
    /// Accounts permitted to receive locked funds.
    pub recipients: LockRecipients,
    /// Accounts permitted to hold locked funds.
    pub holders: Vec<CborHolderAccount>,
    /// Expiry time of the lock.
    pub expiry: TransactionTime,
    /// Effective operation permissions, independent of recipient membership.
    pub roles: Vec<LockRole>,
    /// Token identifiers permitted in the lock.
    pub tokens: Vec<TokenId>,
    /// Opaque metadata bytes, not checked for nested CBOR validity.
    pub metadata: Option<RawCbor>,
}

impl CborSerialize for Upward<LockVariant, String> {
    fn serialize<C: CborEncoder>(&self, encoder: C) -> Result<(), C::WriteError> {
        match self {
            Self::Known(variant) => variant.serialize(encoder),
            Self::Unknown(name) => name.serialize(encoder),
        }
    }
}

impl CborDeserialize for Upward<LockVariant, String> {
    fn deserialize<C: CborDecoder>(decoder: C) -> CborSerializationResult<Self> {
        let name = String::deserialize(decoder)?;
        Ok(match name.as_str() {
            "simpleV0" => Self::Known(LockVariant::SimpleV0),
            _ => Self::Unknown(name),
        })
    }
}

impl CborSerialize for Upward<LockCapability, String> {
    fn serialize<C: CborEncoder>(&self, encoder: C) -> Result<(), C::WriteError> {
        match self {
            Self::Known(capability) => capability.serialize(encoder),
            Self::Unknown(name) => name.serialize(encoder),
        }
    }
}

impl CborDeserialize for Upward<LockCapability, String> {
    fn deserialize<C: CborDecoder>(decoder: C) -> CborSerializationResult<Self> {
        let name = String::deserialize(decoder)?;
        Ok(match name.as_str() {
            "fund" => Self::Known(LockCapability::Fund),
            "release" => Self::Known(LockCapability::Release),
            "send" => Self::Known(LockCapability::Send),
            "cancel" => Self::Known(LockCapability::Cancel),
            _ => Self::Unknown(name),
        })
    }
}

/// Effective capabilities for an account, including holder funding permissions.
#[derive(Debug, Clone, Eq, PartialEq, CborSerialize, CborDeserialize)]
pub struct LockRole {
    /// Account receiving the capabilities.
    pub account: CborHolderAccount,
    /// Effective capabilities, which may include unrecognized capabilities.
    pub roles: Vec<Upward<LockCapability, String>>,
}

impl CborSerialize for LockConfig {
    fn serialize<C: CborEncoder>(&self, encoder: C) -> Result<(), C::WriteError> {
        let Self::V0(config) = self;
        let mut map = encoder.encode_map()?;
        map.serialize_entry("version", &0u64)?;
        map.serialize_entry("variant", &config.variant)?;
        map.serialize_entry("recipients", &config.recipients)?;
        map.serialize_entry("holders", &config.holders)?;
        map.serialize_entry("expiry", &config.expiry)?;
        map.serialize_entry("roles", &config.roles)?;
        map.serialize_entry("tokens", &config.tokens)?;
        if let Some(metadata) = &config.metadata {
            map.serialize_entry("metadata", metadata)?;
        }
        map.end()
    }
}

impl CborDeserialize for LockConfig {
    fn deserialize<C: CborDecoder>(decoder: C) -> CborSerializationResult<Self> {
        match Self::deserialize_maybe_known(decoder)? {
            CborMaybeKnown::Known(config) => Ok(config),
            CborMaybeKnown::Unknown(_) => Err(CborSerializationError::invalid_data(format_args!(
                "unsupported lock configuration version"
            ))),
        }
    }

    fn deserialize_maybe_known<C: CborDecoder>(
        decoder: C,
    ) -> CborSerializationResult<CborMaybeKnown<Self>> {
        let options = decoder.options();
        let value = Value::deserialize(decoder)?;
        let Value::Map(entries) = &value else {
            return Err(CborSerializationError::invalid_data(format_args!(
                "lock configuration must be a map"
            )));
        };
        let mut versions = entries.iter().filter_map(|(key, value)| match key {
            Value::Text(key) if key == "version" => Some(value),
            _ => None,
        });
        let Some(version) = versions.next() else {
            return Err(CborSerializationError::invalid_data(format_args!(
                "lock configuration requires an unsigned version"
            )));
        };
        if versions.next().is_some() {
            return Err(CborSerializationError::invalid_data(format_args!(
                "duplicate lock configuration version"
            )));
        }
        let Value::Positive(version) = version else {
            return Err(CborSerializationError::invalid_data(format_args!(
                "lock configuration requires an unsigned version"
            )));
        };
        if *version != 0 {
            return Ok(CborMaybeKnown::Unknown(value));
        }

        #[derive(CborDeserialize)]
        struct WireConfigV0 {
            #[cbor(key = "version")]
            _version: u64,
            variant: Upward<LockVariant, String>,
            recipients: LockRecipients,
            holders: Vec<CborHolderAccount>,
            expiry: TransactionTime,
            roles: Vec<LockRole>,
            tokens: Vec<TokenId>,
            metadata: Option<RawCbor>,
        }

        // we re-encode here for convenience.
        let wire: WireConfigV0 =
            cbor::cbor_decode_with_options(cbor::cbor_encode(&value), options)?;
        Ok(CborMaybeKnown::Known(Self::V0(LockConfigV0 {
            variant: wire.variant,
            recipients: wire.recipients,
            holders: wire.holders,
            expiry: wire.expiry,
            roles: wire.roles,
            tokens: wire.tokens,
            metadata: wire.metadata,
        })))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v2::upward::CborUpward;
    use concordium_base::contracts_common::AccountAddress;

    const ACCOUNT: AccountAddress = AccountAddress([1; 32]);

    fn sdk_config(recipients: LockRecipients, metadata: Option<RawCbor>) -> LockConfigV0 {
        LockConfigV0 {
            variant: Upward::Known(LockVariant::SimpleV0),
            recipients,
            holders: vec![ACCOUNT.into()],
            expiry: TransactionTime::from_seconds(1_804_806_000),
            roles: vec![LockRole {
                account: ACCOUNT.into(),
                roles: vec![
                    Upward::Known(LockCapability::Fund),
                    Upward::Known(LockCapability::Release),
                    Upward::Known(LockCapability::Send),
                    Upward::Known(LockCapability::Cancel),
                ],
            }],
            tokens: vec!["tT".parse().unwrap()],
            metadata,
        }
    }

    #[test]
    fn known_config_matches_release_p11_fixture() {
        // Output fixture from concordium-base release/p11's lock_config tests.
        let bytes = hex::decode(concat!(
            "a765726f6c657381a265726f6c6573826466756e646473656e64676163636f756e74",
            "d99d73a201d99d71a1011903970358200102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20",
            "66657870697279c11a6b93277066746f6b656e738162745467686f6c6465727381",
            "d99d73a201d99d71a1011903970358200102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20",
            "6776617269616e746873696d706c6556306776657273696f6e006a726563697069656e747363616e79",
        ))
        .unwrap();
        let account = AccountAddress(std::array::from_fn(|i| (i + 1) as u8));
        let mut config = sdk_config(LockRecipients::Any, None);
        config.holders = vec![account.into()];
        config.roles = vec![LockRole {
            account: account.into(),
            roles: vec![
                Upward::Known(LockCapability::Fund),
                Upward::Known(LockCapability::Send),
            ],
        }];
        let expected = CborUpward::Known(LockConfig::V0(config));
        assert_eq!(
            cbor::cbor_decode::<CborUpward<LockConfig>>(&bytes).unwrap(),
            expected
        );
        assert_eq!(cbor::cbor_encode(&expected), bytes);
    }

    #[test]
    fn limited_config_round_trips_with_opaque_metadata() {
        let config = LockConfig::V0(sdk_config(
            LockRecipients::Limited(vec![ACCOUNT.into()]),
            Some(RawCbor::from(vec![0xff, 0x01])),
        ));
        assert_eq!(
            cbor::cbor_decode::<LockConfig>(cbor::cbor_encode(&config)).unwrap(),
            config
        );
    }

    #[test]
    fn unknown_version_round_trips_complete_value() {
        let original = Value::Map(vec![
            (Value::Text("expiry".into()), Value::Null),
            (Value::Text("version".into()), Value::Positive(42)),
        ]);
        let bytes = cbor::cbor_encode(&original);
        let decoded: CborUpward<LockConfig> = cbor::cbor_decode(&bytes).unwrap();
        assert_eq!(decoded, CborUpward::Unknown(original.clone()));
        assert_eq!(
            cbor::cbor_decode::<Value>(cbor::cbor_encode(&decoded)).unwrap(),
            original
        );
        assert!(cbor::cbor_decode::<LockConfig>(&bytes).is_err());
    }

    fn config_fields() -> Vec<(Value, Value)> {
        let config = LockConfig::V0(sdk_config(LockRecipients::Any, None));
        let Value::Map(fields) = cbor::cbor_decode(cbor::cbor_encode(&config)).unwrap() else {
            panic!("expected a config map");
        };
        fields
    }

    fn role_with_capability(capability: Value) -> Value {
        let account =
            cbor::cbor_decode(cbor::cbor_encode(&CborHolderAccount::from(ACCOUNT))).unwrap();
        Value::Array(vec![Value::Map(vec![
            (Value::Text("account".into()), account),
            (Value::Text("roles".into()), Value::Array(vec![capability])),
        ])])
    }

    #[test]
    fn unknown_strings_round_trip() {
        let fields = config_fields()
            .into_iter()
            .map(|(key, value)| {
                let value = match &key {
                    Value::Text(key) if key == "variant" => Value::Text("futureVariant".into()),
                    Value::Text(key) if key == "roles" => {
                        role_with_capability(Value::Text("futureCapability".into()))
                    }
                    _ => value,
                };
                (key, value)
            })
            .collect();
        let bytes = cbor::cbor_encode(&Value::Map(fields));
        let decoded: CborUpward<LockConfig> = cbor::cbor_decode(&bytes).unwrap();
        let Some(LockConfig::V0(config)) = decoded.as_known() else {
            panic!("expected a known version-zero configuration");
        };
        assert_eq!(config.variant, Upward::Unknown("futureVariant".into()));
        assert_eq!(
            config.roles[0].roles.last(),
            Some(&Upward::Unknown("futureCapability".into()))
        );
        assert_eq!(cbor::cbor_encode(&decoded), bytes);
    }
}
