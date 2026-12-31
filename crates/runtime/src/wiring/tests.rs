// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What a run prints.

mod previous;

use std::path::PathBuf;

use super::Problem;
use crate::files::Change;

#[test]
fn problems_and_changes_print_their_file() {
    let problem = Problem {
        path: PathBuf::from("/etc/x"),
        message: "is wrong".to_owned(),
    };
    assert_eq!(problem.to_string(), "/etc/x: is wrong");
    assert_eq!(
        Change::Removed(PathBuf::from("/a")).to_string(),
        "removed /a"
    );
}
