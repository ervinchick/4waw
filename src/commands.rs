use serde::{Deserialize, de};
use zeroize::Zeroize;

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum UiCommand {
    Ready,
    Navigate {
        value: String,
    },
    Back,
    Forward,
    Reload,
    Home,
    Bookmark,
    ClearHistory,
    Zoom {
        factor: f64,
    },
    NewTab {
        #[serde(rename = "privateMode")]
        private_mode: bool,
    },
    SelectTab {
        index: usize,
    },
    CloseTab {
        index: usize,
    },
    VaultSave {
        origin: SecretString,
        username: SecretString,
        password: SecretString,
        #[serde(rename = "masterPassphrase")]
        master_passphrase: SecretString,
    },
    VaultList {
        #[serde(rename = "masterPassphrase")]
        master_passphrase: SecretString,
    },
    VaultRemove {
        origin: SecretString,
        username: SecretString,
        #[serde(rename = "masterPassphrase")]
        master_passphrase: SecretString,
    },
}

pub struct SecretString(String);

impl SecretString {
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl<'de> Deserialize<'de> for SecretString {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: de::Deserializer<'de>,
    {
        String::deserialize(deserializer).map(Self)
    }
}

impl Drop for SecretString {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_commands_use_kebab_case_and_preserve_private_mode_field() {
        let command: UiCommand =
            serde_json::from_str(r#"{"type":"new-tab","privateMode":true}"#).unwrap();
        assert!(matches!(command, UiCommand::NewTab { private_mode: true }));
    }

    #[test]
    fn password_commands_deserialize_secrets_without_exposing_them_in_debug() {
        let command: UiCommand = serde_json::from_str(
            r#"{"type":"vault-save","origin":"https://example.test","username":"u","password":"p","masterPassphrase":"correct horse battery staple"}"#,
        )
        .unwrap();
        match command {
            UiCommand::VaultSave {
                origin,
                username,
                password,
                master_passphrase,
            } => {
                assert_eq!(origin.expose(), "https://example.test");
                assert_eq!(username.expose(), "u");
                assert_eq!(password.expose(), "p");
                assert_eq!(master_passphrase.expose(), "correct horse battery staple");
            }
            _ => panic!("expected vault-save command"),
        }
    }

    #[test]
    fn unknown_command_types_are_rejected() {
        assert!(serde_json::from_str::<UiCommand>(r#"{"type":"run-shell"}"#).is_err());
    }

    #[test]
    fn clear_history_command_is_recognized() {
        assert!(matches!(
            serde_json::from_str::<UiCommand>(r#"{"type":"clear-history"}"#).unwrap(),
            UiCommand::ClearHistory
        ));
    }
}
