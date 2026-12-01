pub(crate) mod bodystructure;
pub(crate) mod parser;
pub(crate) mod rfc2822;

pub use bodystructure::compute_bodystructure;
pub use parser::{Attachment, ParsedMessage};
pub(crate) use rfc2822::{extract_body_text, strip_html};
pub use rfc2822::{mail_to_rfc2822, AttachmentState};
