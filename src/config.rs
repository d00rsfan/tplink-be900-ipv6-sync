use std::{cell::OnceCell, collections::HashMap, env, io::ErrorKind, net::IpAddr, path::Path};

pub const USAGE: &str = "Usage: ipv6-watch [--interface <NAME>] [--include-temporary] [--watch-only]\n       ipv6-watch <NAME> [--include-temporary]\n\nRouter options: --router-ip <IP> --rule-name <NAME> --router-password <PASSWORD>\nSettings are read from command-line options, environment variables, then .env.\nThe executable directory is checked first, followed by the working directory.";

const INTERFACE: &str = "IPV6_SYNC_INTERFACE";
const ROUTER_IP: &str = "IPV6_SYNC_ROUTER_IP";
const RULE_NAME: &str = "IPV6_SYNC_RULE_NAME";
const PASSWORD: &str = "IPV6_SYNC_ROUTER_PASSWORD";

pub struct Config {
    pub interface: String,
    pub include_temporary: bool,
    pub router: Option<RouterConfig>,
}

pub struct RouterConfig {
    pub ip: IpAddr,
    pub rule_name: String,
    pub password: String,
}

pub enum Command {
    Run(Options),
    Help,
}

#[derive(Default)]
pub struct Options {
    interface: Option<String>,
    router_ip: Option<String>,
    rule_name: Option<String>,
    password: Option<String>,
    include_temporary: bool,
    watch_only: bool,
}

pub fn parse_arguments(arguments: impl IntoIterator<Item = String>) -> Result<Command, String> {
    let mut arguments = arguments.into_iter();
    let mut options = Options::default();
    while let Some(argument) = arguments.next() {
        let (flag, inline_value) = match argument.split_once('=') {
            Some((flag, value)) if flag.starts_with('-') => (flag, Some(value)),
            _ => (argument.as_str(), None),
        };
        let slot = match flag {
            "-h" | "--help" if inline_value.is_none() => return Ok(Command::Help),
            "--include-temporary" if inline_value.is_none() => {
                options.include_temporary = true;
                continue;
            }
            "--watch-only" if inline_value.is_none() => {
                options.watch_only = true;
                continue;
            }
            "-i" | "--interface" => &mut options.interface,
            "--router-ip" => &mut options.router_ip,
            "--rule-name" => &mut options.rule_name,
            "--router-password" => &mut options.password,
            _ if !flag.starts_with('-') => {
                set_once(&mut options.interface, argument, "interface")?;
                continue;
            }
            _ => return Err("unknown command-line option".into()),
        };
        let value = inline_value
            .map(str::to_owned)
            .or_else(|| arguments.next())
            .ok_or_else(|| format!("{flag} requires a value"))?;
        set_once(slot, value, flag)?;
    }
    Ok(Command::Run(options))
}

fn set_once(slot: &mut Option<String>, value: String, setting: &str) -> Result<(), String> {
    if slot.replace(value).is_some() {
        return Err(format!("{setting} may be specified only once"));
    }
    Ok(())
}

impl Options {
    pub fn load(self) -> Result<Config, String> {
        let file = OnceCell::new();
        self.resolve_settings(|name| match env::var(name) {
            Ok(value) => Ok(Some(value)),
            Err(env::VarError::NotPresent) => file
                .get_or_init(load_dotenv)
                .as_ref()
                .map(|settings| settings.get(name).cloned())
                .map_err(Clone::clone),
            Err(env::VarError::NotUnicode(_)) => Err(format!("{name} must be valid UTF-8")),
        })
    }

    fn resolve_settings(
        self,
        lookup: impl Fn(&str) -> Result<Option<String>, String>,
    ) -> Result<Config, String> {
        let setting = |argument: Option<String>, name| match argument {
            Some(value) => Ok(Some(value)),
            None => lookup(name),
        };
        let interface = setting(self.interface, INTERFACE)?
            .filter(|value| !value.is_empty())
            .ok_or("an interface name is required")?;
        let router = if self.watch_only {
            None
        } else {
            match (
                setting(self.router_ip, ROUTER_IP)?,
                setting(self.rule_name, RULE_NAME)?,
                setting(self.password, PASSWORD)?,
            ) {
                (None, None, None) => None,
                (Some(ip), Some(rule_name), Some(password))
                    if !rule_name.trim().is_empty() && !password.is_empty() =>
                {
                    let ip = ip
                        .parse()
                        .map_err(|_| "the router IP must be an IPv4 or IPv6 literal")?;
                    Some(RouterConfig { ip, rule_name, password })
                }
                _ => return Err("router synchronization requires a router IP, rule name, and password (or use --watch-only)".into()),
            }
        };
        Ok(Config {
            interface,
            include_temporary: self.include_temporary,
            router,
        })
    }
}

fn load_dotenv() -> Result<HashMap<String, String>, String> {
    if let Ok(executable) = env::current_exe()
        && let Some(directory) = executable.parent()
        && let Some(settings) = read_dotenv(&directory.join(".env"))?
    {
        return Ok(settings);
    }
    read_dotenv(Path::new(".env")).map(Option::unwrap_or_default)
}

fn read_dotenv(path: &Path) -> Result<Option<HashMap<String, String>>, String> {
    let variables = match dotenvy::from_path_iter(path) {
        Ok(variables) => variables,
        Err(dotenvy::Error::Io(error)) if error.kind() == ErrorKind::NotFound => {
            return Ok(None);
        }
        Err(_) => return Err("could not read .env".into()),
    };
    let settings = variables
        .collect::<Result<HashMap<_, _>, _>>()
        .map_err(|_| "invalid .env syntax".to_owned())?;
    Ok(Some(settings))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn options(arguments: &[&str]) -> Result<Options, String> {
        match parse_arguments(arguments.iter().map(|value| (*value).to_owned()))? {
            Command::Run(options) => Ok(options),
            Command::Help => Err("expected run options".into()),
        }
    }

    #[test]
    fn cli_can_run_without_an_environment_or_dotenv() {
        let config = options(&["enp1s0", "--include-temporary"])
            .unwrap()
            .resolve_settings(|_| Ok(None))
            .unwrap();
        assert_eq!(config.interface, "enp1s0");
        assert!(config.include_temporary);
        assert!(config.router.is_none());
    }

    #[test]
    fn cli_takes_priority_for_each_router_setting_it_provides() {
        let config = options(&["--interface=enp1s0", "--rule-name", "ExampleService"])
            .unwrap()
            .resolve_settings(|name| {
                Ok(Some(
                    match name {
                        ROUTER_IP => "192.0.2.1",
                        PASSWORD => "example-password",
                        _ => panic!("CLI provided this setting"),
                    }
                    .into(),
                ))
            })
            .unwrap();
        assert_eq!(config.interface, "enp1s0");
        assert_eq!(config.router.unwrap().rule_name, "ExampleService");
    }

    #[test]
    fn rejects_missing_and_duplicate_interfaces() {
        assert!(
            options(&[])
                .unwrap()
                .resolve_settings(|_| Ok(None))
                .is_err()
        );
        assert!(options(&["enp1s0", "enp2s0"]).is_err());
        assert!(options(&["--interface"]).is_err());
        assert!(
            options(&["--interface="])
                .unwrap()
                .resolve_settings(|_| Ok(None))
                .is_err()
        );
    }

    #[test]
    fn explicit_watch_only_needs_no_fallback_settings() {
        let config = options(&["--interface=enp1s0", "--watch-only"])
            .unwrap()
            .resolve_settings(|_| Err("unusable .env".into()))
            .unwrap();
        assert_eq!(config.interface, "enp1s0");
        assert!(config.router.is_none());
    }
}
