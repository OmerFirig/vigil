// SPDX-License-Identifier: Apache-2.0
//! Prints the JSON Schema of the event format.
fn main() {
    println!("{}", serde_json::to_string_pretty(&vigil_proto::json_schema()).unwrap());
}
