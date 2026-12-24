//! Which items an agent may use, and which of them is the account it means. Nothing here reads a password, a code or a key.

use std::borrow::Cow;

use serde_json::{Value, json};
use url::Url;
use vwclient::{ItemInfo, ItemType};

use crate::address::item_id;
use crate::answers::MAX_ITEMS;
use crate::config::{Action, AllowRule, Config};
use crate::error::{AgentError, Result};
use crate::mcp::{Search, Wanted};
use crate::origin::Binding;
use crate::service::Service;
use crate::vault::View;

/// One item with what may be done with it.
struct Entry<'a> {
    item: ItemInfo,
    /// Only when the item can be used for something.
    rule: Option<Cow<'a, AllowRule>>,
    username: Option<String>,
    binding: Binding,
}

/// The account that was chosen, with the state of the vault in which this is so.
pub(crate) struct Chosen<'a> {
    pub view: View<'a>,
    pub rule: Cow<'a, AllowRule>,
    pub binding: Binding,
    pub username: Option<String>,
}

/// Why no account was chosen, with the accounts there are, if the site is known.
pub struct Unsettled {
    pub error: AgentError,
    accounts: Option<Value>,
}

impl From<AgentError> for Unsettled {
    fn from(error: AgentError) -> Self {
        Unsettled {
            error,
            accounts: None,
        }
    }
}

impl Unsettled {
    /// What an agent gets to see.
    #[must_use]
    pub fn body(self) -> Value {
        let mut v = self.error.body();
        if let Some(a) = self.accounts {
            v["accounts"] = a;
        }
        v
    }
}

/// The rule for an item: the one that names it, whatever that says, else the one for all items, which is for web sign-ins only.
fn rule_for<'a>(cfg: &'a Config, item: &ItemInfo) -> Option<Cow<'a, AllowRule>> {
    if let Some(named) = cfg.rule(&item.id) {
        return Some(Cow::Borrowed(named));
    }
    let all = cfg.all_items.as_ref()?;
    let action = if item.kind != ItemType::Login {
        return None;
    } else if item.passkeys > 0 {
        Action::PasskeyLogin
    } else if item.fields.iter().any(|f| f == "password") {
        Action::WebLogin
    } else {
        return None;
    };
    // Uses are counted by the id, so another spelling must not begin a new count.
    Some(Cow::Owned(all.rule(&item_id(&item.id)?, action)))
}

impl Entry<'_> {
    /// Whether this is an account for the site of the page.
    fn is_for(&self, page: &Url) -> bool {
        self.rule.as_ref().is_some_and(|r| r.signs_in()) && self.binding.at_home(page)
    }

    fn matches(&self, query: &str) -> bool {
        let has = |s: &str| s.to_lowercase().contains(query);
        has(&self.item.name)
            || self.username.as_deref().is_some_and(has)
            || self.binding.origins().iter().any(|o| has(o))
    }

    fn show(&self, s: &Service) -> Value {
        let i = &self.item;
        let has = |f: &str| i.fields.iter().any(|x| x == f);
        let origins = self.binding.origins();
        let usable = self
            .rule
            .as_ref()
            .is_some_and(|r| s.usable(r).is_ok() && !(r.signs_in() && origins.is_empty()));
        json!({
            "id": i.id,
            "name": i.name,
            "username": self.username,
            "type": match i.kind {
                ItemType::Login => "login",
                ItemType::Note => "note",
                ItemType::SshKey => "ssh_key",
                _ => "other",
            },
            "action": self.rule.as_ref().and_then(|r| r.actions.first()).map(|a| a.name()),
            "origins": origins,
            "has_password": has("password"),
            "has_totp": has("totp"),
            "has_passkey": i.passkeys > 0,
            "usable": usable,
        })
    }
}

impl Service {
    fn entry(&self, view: &View<'_>, item: ItemInfo) -> Entry<'_> {
        let rule = rule_for(&self.cfg, &item);
        let origins = rule.as_ref().map_or(&[][..], |r| &r.origins);
        Entry {
            binding: Binding::new(&item.uri_rules, origins),
            username: view.username_of(&item.id),
            rule,
            item,
        }
    }

    /// The items an agent may know of, always in the same order. Without `all_items` those that no rule names are not even decrypted.
    fn entries(&self, view: &View<'_>) -> Result<Vec<Entry<'_>>> {
        let items = if self.cfg.all_items.is_some() {
            view.all_items()?
        } else {
            view.items(self.cfg.allow.iter().map(|r| r.item.as_str()))
        };
        let mut all: Vec<_> = (items.into_iter()).map(|i| self.entry(view, i)).collect();
        all.sort_by_cached_key(|e| (e.item.name.to_lowercase(), e.item.id.clone()));
        Ok(all)
    }

    /// Whether no item can be used at all, which is no reason to open the vault.
    fn has_none(&self) -> bool {
        self.cfg.all_items.is_none() && self.cfg.allow.is_empty()
    }

    /// Metadata of the items an agent may know of.
    ///
    /// # Errors
    /// [`AgentError::NoAccount`] and errors of the vault.
    pub async fn find_items(&self, search: &Search) -> Result<Value> {
        let mut busy = self.busy();
        let mut found = if self.has_none() {
            Vec::new()
        } else {
            self.entries(&self.vault.view().await?)?
        };
        if let Some(page) = &search.url {
            found.retain(|e| e.is_for(page));
            if found.is_empty() {
                return Err(AgentError::NoAccount);
            }
        }
        let query = search.query.trim().to_lowercase();
        found.retain(|e| e.matches(&query));
        let page = found.iter().skip(search.offset).take(MAX_ITEMS);
        let items: Vec<_> = page.map(|e| e.show(self)).collect();
        let next = search.offset.saturating_add(items.len());
        let more = !items.is_empty() && next < found.len();
        busy.success = true;
        Ok(json!({
            "items": items,
            "total": found.len(),
            "next_offset": more.then_some(next),
        }))
    }

    /// The account that an agent means. Both the site and the account have to be named, and they have to belong together:
    /// nothing is guessed, not even when there is only one account.
    pub(crate) async fn choose(
        &self,
        wanted: &Wanted,
    ) -> std::result::Result<Chosen<'_>, Unsettled> {
        let page = wanted.url.as_ref().ok_or(AgentError::UrlRequired)?;
        if let Some(id) = &wanted.item_id {
            let id = item_id(id).ok_or(AgentError::NotAllowed)?;
            // no reason to open the vault
            match self.cfg.rule(&id) {
                Some(r) if !r.signs_in() => return Err(AgentError::NotAllowed.into()),
                Some(r) => self.usable(r)?,
                None if self.cfg.all_items.is_none() => return Err(AgentError::NotAllowed.into()),
                None => {}
            }
            let view = self.vault.view().await?;
            let item = view.items([id.as_str()].into_iter()).pop();
            let e = self.entry(&view, item.ok_or(AgentError::NotAllowed)?);
            if e.binding.is_empty() && e.rule.is_some() {
                return Err(AgentError::NoUsableUri.into());
            }
            let fits = e.is_for(page);
            let rule = e.rule.ok_or(AgentError::NotAllowed)?;
            if !fits {
                return Err(AgentError::OriginMismatch.into());
            }
            if wanted.username.is_some() && wanted.username != e.username {
                return Err(AgentError::AccountUnknown.into());
            }
            return Ok(Chosen {
                view,
                rule,
                binding: e.binding,
                username: e.username,
            });
        }
        if self.has_none() {
            return Err(AgentError::NoAccount.into());
        }
        let view = self.vault.view().await?;
        let mut here = self.entries(&view)?;
        here.retain(|e| e.is_for(page));
        if here.is_empty() {
            return Err(AgentError::NoAccount.into());
        }
        let list = |of: &[Entry<'_>]| of.iter().take(MAX_ITEMS).map(|e| e.show(self)).collect();
        let Some(name) = &wanted.username else {
            return Err(Unsettled {
                error: AgentError::AccountRequired,
                accounts: Some(list(&here)),
            });
        };
        let (mut same, others): (Vec<_>, Vec<_>) =
            (here.into_iter()).partition(|e| e.username.as_ref() == Some(name));
        if same.len() > 1 {
            return Err(Unsettled {
                error: AgentError::AccountAmbiguous,
                accounts: Some(list(&same)),
            });
        }
        let unknown = || Unsettled {
            error: AgentError::AccountUnknown,
            accounts: Some(list(&others)),
        };
        let e = same.pop().ok_or_else(unknown)?;
        let rule = e.rule.ok_or(AgentError::NotAllowed)?;
        Ok(Chosen {
            view,
            rule,
            binding: e.binding,
            username: e.username,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;
    use std::sync::Arc;
    use std::time::Duration;

    use vwclient::testkit::{Account, Fake, Item, Org, rand, rand_email, real_server, rsa_enc};
    use vwclient::{KdfParams, KdfType};

    use super::*;

    const MASTER: &str = "Fake-Master-Pass-9137";
    const SITE: &str = "https://odoo.example.test";

    fn account() -> Account {
        let kdf = KdfParams {
            kind: KdfType::Pbkdf2,
            iterations: 600_000,
            memory_mb: 0,
            parallelism: 0,
        };
        Account::new(&rand_email(), MASTER, kdf)
    }

    fn item(name: &str) -> Item {
        Item {
            user: format!("{name}@example.test"),
            uris: vec![format!("{SITE}/web/login")],
            ..Item::login(name, "Fake-Site-Pass-1")
        }
    }

    fn service(url: &str, email: &str, dir: &std::path::Path) -> Arc<Service> {
        let file = dir.join("master");
        std::fs::write(&file, MASTER).unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        let text = format!(
            "[vault]\nurl = {url:?}\nemail = {email:?}\nmaster_password_file = {file:?}\n[all_items]\nsite = 'odoo'\n"
        );
        Arc::new(Service::new(Config::parse(&text).unwrap()).unwrap())
    }

    /// Names in the vault, and the item that `web_login` would use for an id.
    async fn names(s: &Service) -> Result<Vec<String>> {
        let v = s.find_items(&Search::default()).await?;
        let name = |i: &Value| i["name"].as_str().unwrap().to_owned();
        Ok(v["items"].as_array().unwrap().iter().map(name).collect())
    }

    async fn choose(s: &Service, id: &str) -> Result<String> {
        let wanted = Wanted {
            url: Some(SITE.parse().unwrap()),
            item_id: Some(id.into()),
            username: None,
        };
        let r = s.choose(&wanted).await.map_err(|e| e.error)?;
        Ok(r.rule.item.clone())
    }

    /// What is shared or taken away in the web vault counts after a minute, while the program runs.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_change_in_the_vault_counts_after_a_minute() {
        let f = Fake::start(account()).await;
        let org = "11111111-1111-4111-8111-111111111111";
        f.st().orgs.push(Org {
            id: org.into(),
            key: rand(64),
            name: "Agents".into(),
        });
        let first = f.add_item(&item("first"));
        let dir = tempfile::tempdir().unwrap();
        let s = service(&f.srv.url, &f.acct.email, dir.path());
        assert_eq!(names(&s).await.unwrap(), ["first"]);

        let second = f.add_item(&Item {
            org_id: org.into(),
            ..item("second")
        });
        f.st().ciphers.remove(0);
        s.vault.age(Duration::from_secs(50)).await;
        assert_eq!(names(&s).await.unwrap(), ["first"], "not yet");
        assert_eq!(choose(&s, &second).await, Err(AgentError::NotAllowed));
        s.vault.age(Duration::from_secs(11)).await;
        assert_eq!(choose(&s, &first).await, Err(AgentError::NotAllowed));
        assert_eq!(choose(&s, &second).await, Ok(second.clone()));
        assert_eq!(names(&s).await.unwrap(), ["second"]);

        // a vault that cannot be asked does not prolong anything
        f.st().sync_status = 500;
        s.vault.age(Duration::from_secs(61)).await;
        for _ in 0..2 {
            assert_eq!(names(&s).await, Err(AgentError::VaultUnavailable));
            let r = choose(&s, &second).await;
            assert_eq!(r, Err(AgentError::VaultUnavailable));
        }
    }

    /// The page of a proxy, or an error of the server itself, says nothing about the password. It passes, and so does its effect; and the
    /// server is not asked all the time meanwhile.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_refusal_that_says_nothing_about_the_account_passes() {
        let f = Fake::start(account()).await;
        f.add_item(&item("first"));
        let dir = tempfile::tempdir().unwrap();
        let asked = || f.st().calls["/identity/connect/token"];
        let words = |s: &str| {
            json!({"message": s, "error": "", "error_description": "", "object": "error"})
                .to_string()
        };
        for (status, body) in [
            (403, "<html><h1>403 Forbidden</h1></html>".to_owned()),
            (401, String::new()),
            (403, json!({"error": "access_denied"}).to_string()),
            (400, words("Error loading the user")),
            (429, words("Too many login requests")),
            (503, String::new()),
        ] {
            let s = service(&f.srv.url, &f.acct.email, dir.path());
            f.st().token_answer = Some((status, body.clone()));
            f.st().calls.clear();
            for n in 1..=3 {
                for _ in 0..3 {
                    let r = names(&s).await;
                    assert_eq!(r, Err(AgentError::VaultUnavailable), "{status} {body}");
                }
                assert_eq!(asked(), n, "{status} {body}");
                // 5 seconds, then 10, then 20
                s.vault.age(Duration::from_secs(4 << (n - 1))).await;
                assert!(names(&s).await.is_err());
                assert_eq!(asked(), n, "too early: {status} {body}");
                s.vault.age(Duration::from_secs(1 << (n - 1))).await;
            }
            f.st().token_answer = None;
            assert_eq!(names(&s).await.unwrap(), ["first"], "{status} {body}");
            // the next failure starts with the short pause again
            f.st().sync_status = 500;
            s.vault.age(Duration::from_secs(61)).await;
            assert_eq!(names(&s).await, Err(AgentError::VaultUnavailable));
            f.st().sync_status = 0;
            s.vault.age(Duration::from_secs(5)).await;
            assert_eq!(names(&s).await.unwrap(), ["first"]);
        }
        // the pause does not grow without end
        f.st().token_answer = Some((403, String::new()));
        let s = service(&f.srv.url, &f.acct.email, dir.path());
        for _ in 0..10 {
            assert!(names(&s).await.is_err());
            s.vault.age(Duration::from_secs(300)).await;
        }
        f.st().token_answer = None;
        assert_eq!(names(&s).await.unwrap(), ["first"]);
    }

    /// What the server says about the account stays until a restart.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_refusal_of_the_account_stays() {
        let f = Fake::start(account()).await;
        f.add_item(&item("first"));
        let dir = tempfile::tempdir().unwrap();
        let refused = AgentError::VaultLoginRefused;
        let words = |field: &str, s: &str| Some((400, json!({field: s, "error": ""}).to_string()));
        for (answer, expected) in [
            (
                words("message", "Username or password is incorrect. Try again"),
                refused,
            ),
            (
                words("Message", "Username or password is incorrect. Try again."),
                refused,
            ),
            (words("message", "This user has been disabled"), refused),
            (words("message", "Incorrect client_secret"), refused),
            (
                Some((400, json!({"error": "invalid_grant"}).to_string())),
                refused,
            ),
            (
                Some((400, json!({"error": "invalid_client_version"}).to_string())),
                AgentError::VaultClientTooOld,
            ),
            (
                Some((
                    400,
                    json!({"error": "invalid_grant", "TwoFactorProviders": ["0"]}).to_string(),
                )),
                AgentError::VaultTwoStep,
            ),
        ] {
            let s = service(&f.srv.url, &f.acct.email, dir.path());
            f.st().token_answer.clone_from(&answer);
            f.st().calls.clear();
            assert_eq!(names(&s).await, Err(expected), "{answer:?}");
            f.st().token_answer = None;
            s.vault.age(Duration::from_secs(3600)).await;
            assert_eq!(names(&s).await, Err(expected), "{answer:?}");
            assert_eq!(f.st().calls["/identity/connect/token"], 1);
        }
        // the fake server's own answer to a wrong password
        let s = service(&f.srv.url, "somebody-else@example.test", dir.path());
        assert_eq!(names(&s).await, Err(refused));
        s.vault.age(Duration::from_secs(3600)).await;
        assert_eq!(names(&s).await, Err(refused));
    }

    /// A session that the server has ended is replaced within the call; one that it refuses each time is not, over and over.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_ended_session_is_replaced_once() {
        let f = Fake::start(account()).await;
        f.add_item(&item("first"));
        let dir = tempfile::tempdir().unwrap();
        let s = service(&f.srv.url, &f.acct.email, dir.path());
        assert_eq!(names(&s).await.unwrap(), ["first"]);
        f.st().access = "ended".into();
        f.st().refresh.clear();
        s.vault.age(Duration::from_secs(61)).await;
        assert_eq!(names(&s).await.unwrap(), ["first"]);

        f.st().sync_status = 401;
        f.st().calls.clear();
        s.vault.age(Duration::from_secs(61)).await;
        assert_eq!(names(&s).await, Err(AgentError::VaultUnavailable));
        let calls = f.st().calls.clone();
        assert!(calls["/api/sync"] <= 4, "{calls:?}");
        assert_eq!(names(&s).await, Err(AgentError::VaultUnavailable));
        assert_eq!(f.st().calls, calls);
    }

    /// Uses are counted by the id, so another spelling must not begin a new count.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_item_has_one_id_however_it_is_written() {
        const ID: &str = "abcdef01-0000-4000-8000-00000000000a";
        let f = Fake::start(account()).await;
        f.add_item(&item("first"));
        let dir = tempfile::tempdir().unwrap();
        for stored in [ID.to_owned(), ID.to_uppercase()] {
            f.st().ciphers[0]["id"] = json!(stored);
            let s = service(&f.srv.url, &f.acct.email, dir.path());
            for id in [ID.to_owned(), ID.to_uppercase()] {
                assert_eq!(choose(&s, &id).await.as_deref(), Ok(ID));
            }
            for id in [format!(" {ID}"), format!("{ID}\n"), ID.replace('-', "")] {
                assert_eq!(choose(&s, &id).await, Err(AgentError::NotAllowed));
            }
        }
    }

    /// The same with a collection of a real Vaultwarden, shared the way its administrator does it.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_collection_decides_what_the_agent_can_use() {
        let Some(real) = real_server() else {
            eprintln!("skipped: VWCLIENT_TEST_URL is not set");
            return;
        };
        let (mut owner, mut agent) = (account(), account());
        real.register(&owner).await;
        real.register(&agent).await;
        let token = real.token(&mut owner).await;
        real.token(&mut agent).await;
        let (org, key, shared) = real.create_org(&token, &owner, "Company").await;
        let at = format!("/api/organizations/{org}");
        let of = |c: &str, name: &str| Item {
            org_id: org.clone(),
            collection_ids: vec![c.to_owned()],
            ..item(name)
        };
        let ask = async |method: &str, path: String, body: Value| {
            let r = real.ok(method, &path, &token, Some(&body)).await;
            serde_json::from_str::<Value>(&r).unwrap_or_default()
        };
        let other = json!({"name": vwclient::testkit::enc(&key, "Not for agents"), "users": [], "groups": []});
        let other = ask("POST", format!("{at}/collections"), other).await["id"].clone();
        let other = other.as_str().unwrap();

        let may =
            json!([{"id": shared, "readOnly": true, "hidePasswords": false, "manage": false}]);
        let invite = json!({"emails": [agent.email], "type": 2, "collections": may, "groups": [], "accessSecretsManager": false, "permissions": {}});
        ask("POST", format!("{at}/users/invite"), invite).await;
        let users = real.ok("GET", &format!("{at}/users"), &token, None).await;
        let users: Value = serde_json::from_str(&users).unwrap();
        let is_agent = |u: &&Value| u["email"] == json!(agent.email);
        let member = users["data"].as_array().unwrap().iter().find(is_agent);
        let member = member.unwrap()["id"].as_str().unwrap().to_owned();
        let for_agent = json!({"key": rsa_enc(&agent.public(), &key)});
        ask("POST", format!("{at}/users/{member}/confirm"), for_agent).await;

        let mine = real
            .create_item(&token, &owner, &of(&shared, "shared"), &key)
            .await;
        let hidden = real
            .create_item(&token, &owner, &of(other, "hidden"), &key)
            .await;
        let own = real
            .create_item(&token, &owner, &item("personal"), &[])
            .await;
        let dir = tempfile::tempdir().unwrap();
        let s = service(&real.base, &agent.email, dir.path());
        assert_eq!(names(&s).await.unwrap(), ["shared"]);
        assert_eq!(choose(&s, &mine).await, Ok(mine.clone()));
        for id in [&hidden, &own] {
            assert_eq!(choose(&s, id).await, Err(AgentError::NotAllowed));
        }

        // one goes into the collection, the other out of it
        for (id, to) in [(&hidden, shared.as_str()), (&mine, other)] {
            let to = json!({"collectionIds": [to]});
            ask("PUT", format!("/api/ciphers/{id}/collections"), to).await;
        }
        s.vault.age(Duration::from_secs(61)).await;
        assert_eq!(names(&s).await.unwrap(), ["hidden"]);
        assert_eq!(choose(&s, &hidden).await, Ok(hidden.clone()));
        assert_eq!(choose(&s, &mine).await, Err(AgentError::NotAllowed));

        // and the agent leaves the organization
        real.ok("DELETE", &format!("{at}/users/{member}"), &token, None)
            .await;
        s.vault.age(Duration::from_secs(61)).await;
        assert_eq!(choose(&s, &hidden).await, Err(AgentError::NotAllowed));
        assert_eq!(names(&s).await.unwrap(), Vec::<String>::new());
    }
}
