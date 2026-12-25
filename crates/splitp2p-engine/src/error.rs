use splitp2p_core::crypto::InvalidCurrency;
use splitp2p_core::invite::InviteError;
use splitp2p_core::record::SignRecordError;
use splitp2p_core::split::SplitError;
use splitp2p_core::store::StoreError;
use splitp2p_core::validate::ValidationError;
use splitp2p_net::node::{AddressError, NodeError};
use thiserror::Error as ThisError;

/// The user interface translates these into its own language.
#[derive(Debug, Clone, PartialEq, Eq, ThisError)]
pub enum Error {
    #[error("there is no profile yet")]
    NoProfile,
    #[error("there already is a profile")]
    ProfileExists,
    /// The folder observes groups, so it cannot have a profile.
    #[error("the folder belongs to an observer")]
    ObserverFolder,
    /// The folder has a profile, so it cannot observe groups.
    #[error("the folder belongs to a member")]
    MemberFolder,
    #[error("the identity key is missing or belongs to another profile")]
    ReadOnly,
    #[error("a key file is damaged")]
    BadKeyFile,
    #[error("another process already runs the network for this folder")]
    AlreadyRunning,
    #[error("the network is not running")]
    NoNetwork,

    #[error("malformed id")]
    InvalidId,
    #[error("unknown group")]
    UnknownGroup,
    #[error("unknown record")]
    UnknownRecord,
    #[error("only the author can change a record")]
    NotAuthor,
    #[error("the record is deleted")]
    Deleted,
    #[error("the record is of another kind")]
    WrongKind,
    #[error("the group is full")]
    GroupFull,

    #[error("invalid name")]
    InvalidName,
    /// Not a code of ISO 4217 when creating a group.
    #[error("invalid currency")]
    InvalidCurrency,
    /// An invitation names a currency that only a newer version may know.
    #[error("unknown currency")]
    UnknownCurrency,
    #[error("invalid invitation")]
    InvalidInvite,
    #[error("malformed address")]
    InvalidAddress,
    #[error("the address lacks the peer id")]
    AddressWithoutPeer,
    /// Name of the field that breaks a limit.
    #[error("invalid value: {0}")]
    InvalidField(String),
    #[error("the number of people is not allowed")]
    PeopleCount,
    #[error("a person takes part twice")]
    DuplicatePerson,
    #[error("the amounts do not add up to the total")]
    AmountSum,
    #[error("the percentages do not add up to 100")]
    PercentSum,
    #[error("the shares add up to zero")]
    ShareSum,

    #[error("the database was written by a newer version")]
    TooNew,
    #[error("the file is not a SplitP2P database")]
    ForeignDatabase,
    #[error("storage error: {0}")]
    Storage(String),
    #[error("network error: {0}")]
    Network(String),
    #[error("internal error")]
    Internal,
}

impl From<StoreError> for Error {
    fn from(error: StoreError) -> Self {
        match error {
            StoreError::Sqlite(_) | StoreError::Io(_) => Self::Storage(error.to_string()),
            StoreError::TooNew { .. } => Self::TooNew,
            StoreError::ForeignDatabase => Self::ForeignDatabase,
            StoreError::NoProfile => Self::NoProfile,
            StoreError::ProfileExists => Self::ProfileExists,
            StoreError::ObserverDatabase => Self::ObserverFolder,
            StoreError::InvalidName => Self::InvalidName,
            StoreError::UnknownCurrency => Self::UnknownCurrency,
            StoreError::SignerMismatch => Self::ReadOnly,
            StoreError::UnknownGroup => Self::UnknownGroup,
            StoreError::UnknownRecord => Self::UnknownRecord,
            StoreError::NotAuthor => Self::NotAuthor,
            StoreError::Deleted => Self::Deleted,
            StoreError::WrongKind => Self::WrongKind,
            StoreError::GroupFull => Self::GroupFull,
            StoreError::Invite(error) => error.into(),
            StoreError::Sign(SignRecordError::Invalid(ValidationError::Limit(field))) => {
                Self::InvalidField(format!("{field:?}"))
            }
            StoreError::Sign(SignRecordError::Invalid(ValidationError::PayloadTooLarge)) => {
                Self::InvalidField("Size".into())
            }
            StoreError::Sign(_)
            | StoreError::RecordExists
            | StoreError::RevisionsExhausted
            | StoreError::Random(_) => {
                tracing::error!("unexpected: {error}");
                Self::Internal
            }
        }
    }
}

impl From<InviteError> for Error {
    fn from(error: InviteError) -> Self {
        tracing::debug!("invitation refused: {error}");
        Self::InvalidInvite
    }
}

impl From<InvalidCurrency> for Error {
    fn from(_: InvalidCurrency) -> Self {
        Self::InvalidCurrency
    }
}

impl From<SplitError> for Error {
    fn from(error: SplitError) -> Self {
        match error {
            SplitError::PeopleCount => Self::PeopleCount,
            SplitError::Duplicate => Self::DuplicatePerson,
            SplitError::AmountSum => Self::AmountSum,
            SplitError::PercentSum => Self::PercentSum,
            SplitError::ShareSum => Self::ShareSum,
        }
    }
}

impl From<AddressError> for Error {
    fn from(error: AddressError) -> Self {
        match error {
            AddressError::Malformed => Self::InvalidAddress,
            AddressError::WithoutPeer => Self::AddressWithoutPeer,
        }
    }
}

impl From<NodeError> for Error {
    fn from(error: NodeError) -> Self {
        match error {
            NodeError::Network(error) => Self::Network(error),
            NodeError::Thread(error) => error.into(),
            NodeError::Stopped => Self::Internal,
        }
    }
}

impl From<std::io::Error> for Error {
    fn from(error: std::io::Error) -> Self {
        Self::Storage(error.to_string())
    }
}
