//! Makes the vault account for `scripts/kubernetes.sh`, which does the rest.

mod common;

use common::{MASTER, TestVault, login_item};

#[tokio::test]
#[ignore = "part of scripts/kubernetes.sh"]
async fn prepare() {
    let dir = std::path::PathBuf::from(std::env::var("TEST_DIR").unwrap());
    let v = TestVault::with(&[login_item("Fake site", "https://site.example.test")]).await;
    std::fs::write(dir.join("master-password"), MASTER).unwrap();
    std::fs::write(dir.join("email"), &v.email).unwrap();
    std::fs::write(dir.join("item"), &v.ids[0]).unwrap();
}
