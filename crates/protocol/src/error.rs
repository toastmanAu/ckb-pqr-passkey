//! One error enum for every layer. The discriminant is the script exit code, so a
//! failing transaction names the rule that refused it. All values are 1..=127: CKB
//! treats any nonzero i8 as failure and ckb-std reserves negatives for itself.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(i8)]
pub enum Error {
    // 1..=9 syscall / environment
    Syscall = 1,
    Encoding = 2,
    LengthOverflow = 3,
    Unimplemented = 4,
    TooLarge = 5,

    // 10..=19 script identity and role
    ScriptMalformed = 10,
    ScriptHashType = 11,
    ScriptArgs = 12,
    RoleConfusion = 13,
    GroupShape = 14,
    StateLockMismatch = 15,
    StateTypeMismatch = 16,
    CreationId = 17,
    CapacityDecreased = 18,
    StateCellCount = 19,

    // 20..=49 state bytes
    StateTruncated = 20,
    StateMagic = 21,
    StateVersion = 22,
    StateStatus = 23,
    StateHeader = 24,
    StateFlags = 25,
    StateCounts = 26,
    StateLengths = 27,
    StateReserved = 28,
    StateRecoveryConfig = 29,
    FloorMalformed = 30,
    FloorMask = 31,
    EntryMalformed = 32,
    EntryOrder = 33,
    EntryAlgorithm = 34,
    EntryFamily = 35,
    EntryKey = 36,
    EntryAux = 37,
    EntryCapabilities = 38,
    EntryDuplicateKey = 39,
    PolicyMalformed = 40,
    PolicySet = 41,
    PolicyRequirement = 42,
    PolicyBelowFloor = 43,
    PolicyUnsatisfiable = 44,
    PendingMalformed = 45,
    StateTrailing = 46,

    // 50..=59 witness envelope
    WitnessTruncated = 50,
    WitnessMagic = 51,
    WitnessHeader = 52,
    WitnessOperation = 53,
    WitnessCounts = 54,
    WitnessLengths = 55,
    WitnessProofEntry = 56,
    WitnessProofOrder = 57,
    WitnessArgsMalformed = 58,
    WitnessMissing = 59,

    // 60..=79 authorization and transitions
    SequenceMismatch = 60,
    OperationNotAllowed = 61,
    UnknownSlot = 62,
    SlotNotEligible = 63,
    PolicyNotMet = 64,
    EnrollmentSetMismatch = 65,
    TransitionSequence = 66,
    TransitionStatus = 67,
    TransitionMutation = 68,
    FloorDecreased = 69,
    RecoveryCommitment = 70,
    SinceInvalid = 71,
    SinceImmature = 72,
    UnexpectedProofs = 73,
    SequenceExhausted = 74,

    // 80..=99 verifier resolution and spawn
    VerifierDepMissing = 80,
    VerifierDepAmbiguous = 81,
    VerifierCodeHash = 82,
    VerifierSpawn = 83,
    VerifierPipe = 84,
    VerifierWrite = 85,
    VerifierWait = 86,
    VerifierRejected = 87,

    // 100..=109 transaction access
    TxMalformed = 100,
    TxTooLarge = 101,
    WitnessCount = 102,
    TranscriptFraming = 103,

    // 110..=119 verifier request (child side)
    RequestMalformed = 110,
    ProofMalformed = 111,
}

pub type Result<T> = core::result::Result<T, Error>;

impl Error {
    #[inline]
    pub fn code(self) -> i8 {
        self as i8
    }
}
