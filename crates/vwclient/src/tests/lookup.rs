// Changed for Vaultwarden MCP in 2026 (see NOTICE): one more test.

//! The metadata of items for the lookup: names, ids, folders, organizations, field names and addresses; never a
//! value.

use std::sync::Arc;

use super::kit::*;
use crate::{Error, ItemType, KdfParams};

async fn vault() -> (Fake, Arc<Account>) {
    let acct = Account::new("lookup@example.test", "lookup-pw", KdfParams::pbkdf2(5000));
    let f = Fake::start(acct).await;
    let a = Arc::clone(&f.acct);
    f.st().orgs.push(Org {
        id: "11111111-1111-4111-8111-111111111111".into(),
        key: rand(64),
        name: "Example Org".into(),
    });
    let org_id = f.st().orgs[0].id.clone();
    f.st()
        .folders
        .push(("f0000000-0000-4000-8000-000000000001".into(), "Work".into()));
    f.add_item(&Item {
        user: "alice".into(),
        notes: "NOTE-VALUE".into(),
        uris: vec![
            "https://app.example.test:8443/login?x=SECRET-QUERY".into(),
            "https://other.example.test".into(),
        ],
        fields: vec![
            field("token", "TOK-VALUE", 1),
            field("password", "custom-pw-VALUE", 0),
            field("empty", "", 0),
            field("linked", "", 3),
        ],
        folder_id: "f0000000-0000-4000-8000-000000000001".into(),
        item_key: true,
        ..Item::login("Tracker (prod)", "PW-VALUE-1")
    });
    f.add_item(&Item {
        kind: 2,
        name: "a note".into(),
        notes: "BODY-VALUE".into(),
        ..Item::default()
    });
    f.add_item(&Item {
        org_id,
        ..Item::login("org item", "ORG-PW-VALUE")
    });
    f.add_item(&Item {
        deleted: true,
        ..Item::login("trashed", "gone")
    });
    (f, a)
}

#[tokio::test]
async fn list_items_has_names_folders_fields_and_addresses_and_no_value() {
    let (f, a) = vault().await;
    let c = unlock_sync(&f, &a).await;
    let items = c.list_items().expect("list");
    // the deleted item is not there
    assert_eq!(items.len(), 3, "{items:?}");
    let t = items
        .iter()
        .find(|i| i.name == "Tracker (prod)")
        .expect("tracker");
    assert_eq!(t.kind, ItemType::Login);
    assert_eq!(t.folder.as_deref(), Some("Work"));
    assert_eq!(t.org_id, None);
    assert_eq!(t.org_name, None);
    assert_eq!(t.id, "00000000-0000-4000-8000-000000000001");
    assert_eq!(t.uris.len(), 2);
    // built-ins that hold a value, then the custom fields; a custom field named like a built-in one is spelled
    // the way a placeholder spells it; a linked field has no value and is left out
    assert_eq!(
        t.fields,
        [
            "username",
            "password",
            "notes",
            "uri",
            "token",
            "field:password",
            "empty"
        ]
    );
    let n = items.iter().find(|i| i.name == "a note").expect("note");
    assert_eq!(n.kind, ItemType::Note);
    assert_eq!(n.fields, ["notes"]);
    let o = items
        .iter()
        .find(|i| i.name == "org item")
        .expect("org item");
    assert_eq!(o.org_name.as_deref(), Some("Example Org"));
    assert_eq!(o.folder, None);
    // no value anywhere in what the lookup keeps
    let text = format!("{items:?}");
    for v in [
        "PW-VALUE-1",
        "TOK-VALUE",
        "NOTE-VALUE",
        "BODY-VALUE",
        "ORG-PW-VALUE",
        "custom-pw-VALUE",
        "alice",
    ] {
        assert!(!text.contains(v), "{v} in {text}");
    }
}

#[tokio::test]
async fn by_id_info_and_the_miss() {
    let (f, a) = vault().await;
    let c = unlock_sync(&f, &a).await;
    let r = c
        .find_by_id("00000000-0000-4000-8000-000000000001")
        .expect("by id");
    assert_eq!(r.name, "Tracker (prod)");
    assert_eq!(r.uris.len(), 2);
    // an id that no item has
    assert!(matches!(
        c.find_by_id("00000000-0000-4000-8000-00000000000A"),
        Err(Error::NotFound)
    ));
    assert!(matches!(c.find_by_id("no-such-id"), Err(Error::NotFound)));
    // a deleted item is not found by its id either
    assert!(matches!(
        c.find_by_id("00000000-0000-4000-8000-000000000004"),
        Err(Error::NotFound)
    ));
    let info = c.item_info(&r).expect("info");
    assert_eq!(info.name, "Tracker (prod)");
    assert_eq!(info.folder.as_deref(), Some("Work"));
    // the name travels in the reference found by name too
    assert_eq!(
        c.find_one("Tracker (prod)").expect("find").name,
        "Tracker (prod)"
    );
    // the value of the field that exists but is empty is told apart by the daemon with the info
    assert!(matches!(c.resolve(&r, "empty"), Err(Error::NotFound)));
    assert!(info.fields.iter().any(|f| f == "empty"));
    assert!(!info.fields.iter().any(|f| f == "linked"));
}

#[tokio::test]
async fn locked_vault_lists_nothing() {
    let (f, a) = vault().await;
    let c = unlock_sync(&f, &a).await;
    c.lock();
    assert!(matches!(c.list_items(), Err(Error::Locked)));
    assert!(matches!(c.find_by_id("x"), Err(Error::Locked)));
}

/// An item has one id, in small letters, however the server or a person writes it; and it can be read by it.
#[tokio::test]
async fn an_id_in_capitals_is_the_same_item() {
    const ID: &str = "abcdef01-0000-4000-8000-00000000000a";
    let (f, a) = vault().await;
    f.add_item(&Item::login("capital", "pw-capital"));
    f.st().ciphers.last_mut().expect("item")["id"] = serde_json::json!(ID.to_uppercase());
    let c = unlock_sync(&f, &a).await;
    for id in [ID.to_owned(), ID.to_uppercase()] {
        let mut r = c.find_by_id(&id).expect("by id");
        assert_eq!(r.id, ID);
        assert_eq!(c.item_info(&r).expect("info").id, ID);
        r.id = id; // a reference that somebody else made
        let v = c.resolve(&r, "password").expect("password");
        assert_eq!(v.expose(), b"pw-capital");
    }
    assert_eq!(c.find_one("capital").expect("by name").id, ID);
}
