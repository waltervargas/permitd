//! Screens create bodies (container, pod, volume) for what they would reach beyond
//! the object being created. Field names and value sets follow podman v5.4.2
//! (`pkg/specgen`, `pkg/domain/entities/types/volumes.go`), matched as Go matches them.
//!
//! - Plain fields (image, env, labels, ports, bridge networking, ...) pass.
//! - References to other objects become `*:use` checks: `pod` -> `pods:use`,
//!   named `volumes[].Name` -> `volumes:use`, `Networks` keys -> `networks:use`.
//! - Everything else is "unconfined" (host paths, host or another container's
//!   namespaces, volumes_from, devices, privileged, unknown fields, volume driver
//!   options) and needs `create:unconfined`. Unknown fields fail closed.

use serde_json::Value;

use crate::error::AppError;
use crate::routing::body::{Entries, fold_key};

/// Another object a create body would attach to: `action` on `resource_type` named `reference`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Use {
    pub action: &'static str,
    pub resource_type: &'static str,
    pub reference: String,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Screen {
    /// Why the body is unconfined (field names); empty means confined.
    pub unconfined: Vec<String>,
    pub uses: Vec<Use>,
}

/// Plain container-create fields: no effect outside the container itself.
/// `secrets`/`secret_env` are authorized separately (`secrets:use`).
const CONTAINER_PLAIN: &[&str] = &[
    "name", "image", "env", "labels", "command", "entrypoint", "work_dir", "user",
    "restart_policy", "restart_tries", "stop_signal", "stop_timeout", "terminal", "stdin",
    "remove", "hostname", "timezone", "umask", "read_only_filesystem", "no_new_privileges",
    "cap_drop", "healthconfig", "health_check_on_failure_action", "portmappings",
    "publish_image_ports", "expose", "dns_server", "dns_search", "dns_option", "hostadd",
    "init", "resource_limits", "secrets", "secret_env",
];

const POD_PLAIN: &[&str] = &[
    "name", "labels", "hostname", "exit_policy", "restart_policy", "restart_tries",
    "portmappings", "dns_server", "dns_search", "dns_option", "hostadd", "shared_namespaces",
];

const VOLUME_PLAIN: &[&str] = &["name", "label", "labels", "ignoreifexists"];

/// Namespace modes that stay inside the container (or its already-authorized pod).
const NS_CONFINED: &[&str] = &[
    "", "default", "private", "bridge", "none", "pod", "shareable", "keep-id", "no-map", "auto",
];

/// The screen for a create action, or `None` for actions that aren't screened.
pub fn screen_create(action: &str, body: &[u8]) -> Result<Option<Screen>, AppError> {
    let plain = match action {
        "containers:create" => CONTAINER_PLAIN,
        "pods:create" => POD_PLAIN,
        "volumes:create" => VOLUME_PLAIN,
        _ => return Ok(None),
    };
    let top = Entries::parse(body)?;
    let mut seen = std::collections::BTreeSet::new();
    let mut s = Screen::default();
    for (key, value) in &top.0 {
        let k = fold_key(key);
        if !seen.insert(k.clone()) {
            return Err(AppError::BadRequest(format!("ambiguous body field {key:?}")));
        }
        if value.is_null() || plain.contains(&k.as_str()) {
            continue;
        }
        match (action, k.as_str()) {
            (_, "netns" | "pidns" | "ipcns" | "utsns" | "cgroupns" | "userns")
                if action != "volumes:create" =>
            {
                if !namespace_confined(value)? {
                    s.unconfined.push(k);
                }
            }
            ("containers:create", "pod") => match value {
                Value::String(p) if !p.is_empty() => s.uses.push(Use {
                    action: "pods:use",
                    resource_type: "Pod",
                    reference: p.clone(),
                }),
                Value::String(_) => {}
                _ => return Err(AppError::BadRequest("`pod` is not a string".into())),
            },
            ("containers:create" | "pods:create", "networks") => {
                let nets = Entries::parse(value.to_string().as_bytes())?;
                for (net, _) in &nets.0 {
                    s.uses.push(Use {
                        action: "networks:use",
                        resource_type: "Network",
                        reference: net.clone(),
                    });
                }
            }
            ("containers:create", "volumes") => named_volumes(value, &mut s)?,
            ("volumes:create", "driver") => match value {
                Value::String(d) if d.is_empty() || d == "local" => {}
                _ => s.unconfined.push(k),
            },
            ("volumes:create", "options") => match value {
                Value::Object(o) if o.is_empty() => {}
                _ => s.unconfined.push(k),
            },
            _ => s.unconfined.push(k),
        }
    }
    Ok(Some(s))
}

/// `{nsmode, value}` with a confined mode and no value (a value names a path or container).
fn namespace_confined(v: &Value) -> Result<bool, AppError> {
    let e = Entries::parse(v.to_string().as_bytes())?;
    let mode = match e.field("nsmode")? {
        None | Some(Value::Null) => "",
        Some(Value::String(m)) => m.as_str(),
        Some(_) => return Err(AppError::BadRequest("`nsmode` is not a string".into())),
    };
    let value_empty = match e.field("value")? {
        None | Some(Value::Null) => true,
        Some(Value::String(v)) => v.is_empty(),
        Some(_) => false,
    };
    let only_known = e.0.iter().all(|(k, _)| matches!(fold_key(k).as_str(), "nsmode" | "value"));
    Ok(NS_CONFINED.contains(&mode) && value_empty && only_known)
}

/// Named volumes: only `Name`, `Dest`, `Options`; a non-empty `Name` needs `volumes:use`.
fn named_volumes(v: &Value, s: &mut Screen) -> Result<(), AppError> {
    let Value::Array(items) = v else {
        return Err(AppError::BadRequest("`volumes` is not an array".into()));
    };
    for item in items {
        let e = Entries::parse(item.to_string().as_bytes())?;
        if e.0.iter().any(|(k, _)| !matches!(fold_key(k).as_str(), "name" | "dest" | "options")) {
            s.unconfined.push("volumes".into());
        }
        match e.field("name")? {
            None | Some(Value::Null) => {}
            Some(Value::String(n)) if n.is_empty() => {}
            Some(Value::String(n)) => s.uses.push(Use {
                action: "volumes:use",
                resource_type: "Volume",
                reference: n.clone(),
            }),
            Some(_) => return Err(AppError::BadRequest("volumes[].Name is not a string".into())),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn screen(action: &str, body: Value) -> Screen {
        screen_create(action, body.to_string().as_bytes()).unwrap().unwrap()
    }

    fn uses(s: &Screen) -> Vec<(&str, &str)> {
        s.uses.iter().map(|u| (u.action, u.reference.as_str())).collect()
    }

    #[test]
    fn pong_create_body_is_confined_and_uses_its_network() {
        let s = screen("containers:create", json!({
            "name": "waltervargas-pong-main", "image": "ghcr.io/waltervargas/pong:main",
            "env": {"NODE_ENV": "production"}, "labels": {"app": "pong"},
            "netns": {"nsmode": "bridge"}, "networks": {"apps": {}},
            "restart_policy": "unless-stopped"
        }));
        assert!(s.unconfined.is_empty(), "{s:?}");
        assert_eq!(uses(&s), vec![("networks:use", "apps")]);
    }

    #[test]
    fn transcendence_postgres_uses_pod_and_volume() {
        let s = screen("containers:create", json!({
            "name": "kt-main-postgres", "image": "docker.io/library/postgres:16",
            "pod": "kt-main", "env": {"POSTGRES_DB": "t"},
            "volumes": [{"Name": "kt-main-data", "Dest": "/var/lib/postgresql/data"}]
        }));
        assert!(s.unconfined.is_empty(), "{s:?}");
        assert_eq!(uses(&s), vec![("pods:use", "kt-main"), ("volumes:use", "kt-main-data")]);
    }

    #[test]
    fn host_bind_mount_is_unconfined() {
        let s = screen("containers:create", json!({"name": "x", "image": "i",
            "mounts": [{"type": "bind", "source": "/home/permitd/.local/share/containers", "destination": "/s"}]}));
        assert_eq!(s.unconfined, vec!["mounts"]);
    }

    #[test]
    fn joining_another_containers_pid_namespace_is_unconfined() {
        let s = screen("containers:create", json!({"name": "x", "image": "i",
            "pidns": {"nsmode": "container", "value": "finxul-litellm"}}));
        assert_eq!(s.unconfined, vec!["pidns"]);
    }

    #[test]
    fn host_network_is_unconfined() {
        let s = screen("containers:create", json!({"name": "x", "image": "i", "netns": {"nsmode": "host"}}));
        assert_eq!(s.unconfined, vec!["netns"]);
    }

    #[test]
    fn namespace_key_case_variant_is_still_screened() {
        let s = screen("containers:create", json!({"name": "x", "image": "i", "PIDNS": {"NSMode": "host"}}));
        assert_eq!(s.unconfined, vec!["pidns"]);
    }

    #[test]
    fn volumes_from_privileged_devices_and_unknown_fields_are_unconfined() {
        let s = screen("containers:create", json!({"name": "x", "image": "i",
            "volumes_from": ["finxul-postgres"], "privileged": true,
            "devices": [{"path": "/dev/kvm"}], "some_future_field": 1}));
        assert_eq!(s.unconfined, vec!["volumes_from", "privileged", "devices", "some_future_field"]);
    }

    #[test]
    fn overlay_and_extra_named_volume_fields_are_unconfined() {
        let s = screen("containers:create", json!({"name": "x", "image": "i",
            "overlay_volumes": [{"source": "/etc", "destination": "/e"}],
            "volumes": [{"Name": "v", "Dest": "/d", "SubPath": "../.."}]}));
        assert_eq!(s.unconfined, vec!["overlay_volumes", "volumes"]);
        assert_eq!(uses(&s), vec![("volumes:use", "v")]);
    }

    #[test]
    fn duplicate_folded_keys_are_bad_request() {
        let r = screen_create("containers:create", br#"{"name":"x","pod":"a","Pod":"b"}"#);
        assert!(matches!(r, Err(AppError::BadRequest(_))));
    }

    #[test]
    fn transcendence_pod_body_is_confined_and_uses_its_network() {
        let s = screen("pods:create", json!({"name": "kt-main", "labels": {"a": "b"},
            "netns": {"nsmode": "bridge"}, "networks": {"apps": {}}}));
        assert!(s.unconfined.is_empty(), "{s:?}");
        assert_eq!(uses(&s), vec![("networks:use", "apps")]);
    }

    #[test]
    fn pod_with_host_bind_or_host_pid_is_unconfined() {
        let s = screen("pods:create", json!({"name": "p", "pidns": {"nsmode": "host"},
            "mounts": [{"type": "bind", "source": "/"}]}));
        assert_eq!(s.unconfined, vec!["pidns", "mounts"]);
    }

    #[test]
    fn plain_volume_create_is_confined() {
        let s = screen("volumes:create", json!({"name": "kt-main-data", "Driver": "local", "Options": {}}));
        assert!(s.unconfined.is_empty(), "{s:?}");
    }

    #[test]
    fn volume_backed_by_host_path_is_unconfined() {
        let s = screen("volumes:create", json!({"name": "v",
            "Options": {"type": "none", "o": "bind", "device": "/home"}}));
        assert_eq!(s.unconfined, vec!["options"]);
        let s = screen("volumes:create", json!({"name": "v", "Driver": "image"}));
        assert_eq!(s.unconfined, vec!["driver"]);
    }

    #[test]
    fn other_actions_are_not_screened() {
        assert_eq!(screen_create("secrets:create", b"not json").unwrap(), None);
    }
}
