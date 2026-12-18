//! The sing-box configuration of Qingzhou: a pure builder and an independent validator.
//!
//! The builder turns the imported lines (outbounds or endpoints already assembled by the node module), the selected
//! line, the program lists and the rules directory into the complete configuration: one TUN inbound, split DNS, the
//! fixed route rules and the lines. The validator checks any configuration against what the caller expects, without
//! trusting the builder, and [`emit`] makes sure the bytes handed to the core are the bytes that were validated.

mod address;
mod builder;
pub mod constants;
mod emit;
mod error;
mod json;
mod line;
mod node;
mod programs;
mod schema;
mod validator;

pub use address::{ExclusionPolicy, Ipv4Net, canonical_ipv4, exclusion_problem};
pub use builder::{BuildOptions, ControllerEndpoint, build, rule_set_path};
pub use emit::{build_and_emit, emit, parse_strict, to_stdin_bytes, validate_bytes};
pub use error::{ConfigError, EmitError, Rejected};
pub use line::{
    Line, LineKind, MAX_TAG_LEN, PROTOCOLS, ProgramRoute, ProgramTarget, SwitchMode,
    line_id_of_tag, line_tag, loaded_lines, protocol_kind, tag_problem,
};
pub use node::{line_from_generated, line_from_node};
pub use programs::{check_routing, is_program, program_problem};
pub use schema::{DIAL_FIELDS, SS_METHODS, UTLS_FINGERPRINTS};
pub use validator::{Expectation, MAX_NODES, validate};
