use crate::cedar::engine::CedarEngine;

#[test]
fn run_policies_load_strictly() {
    CedarEngine::load(
        concat!(env!("CARGO_MANIFEST_DIR"), "/schema.cedarschema"),
        concat!(env!("CARGO_MANIFEST_DIR"), "/run/policies"),
    )
    .unwrap();
}

#[test]
fn example_policies_load_strictly() {
    CedarEngine::load(
        concat!(env!("CARGO_MANIFEST_DIR"), "/schema.cedarschema"),
        concat!(env!("CARGO_MANIFEST_DIR"), "/examples/policies"),
    )
    .unwrap();
}

mod matrix {
    use crate::cedar::engine::CedarEngine;
    use crate::cedar::entities::ResourceRef;
    use crate::cedar::eval::evaluate;
    use crate::jwt::principal::Principal;
    use std::collections::BTreeMap;

    fn engine(extra: &str) -> CedarEngine {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/run/policies");
        let mut all = String::new();
        let mut files: Vec<_> = std::fs::read_dir(dir).unwrap().map(|e| e.unwrap().path()).collect();
        files.sort();
        for f in files.iter().filter(|p| p.extension().is_some_and(|e| e == "cedar")) {
            all.push_str(&std::fs::read_to_string(f).unwrap());
            all.push('\n');
        }
        all.push_str(extra);
        CedarEngine::from_str(include_str!("../../schema.cedarschema"), &all).unwrap()
    }

    fn finxul(issuer: &str) -> Principal {
        Principal {
            entity_type: "Permitd::Service".into(),
            id: "finxul-ai-backend".into(),
            issuer: issuer.into(),
            attrs: BTreeMap::from([
                ("issuer".to_string(), issuer.to_string()),
                ("sub".to_string(), "finxul-ai-backend".to_string()),
            ]),
        }
    }

    fn pong() -> Principal {
        let repo = "waltervargas/pong";
        Principal {
            entity_type: "Permitd::Workflow".into(),
            id: repo.into(),
            issuer: "https://token.actions.githubusercontent.com".into(),
            attrs: [
                ("repository", repo),
                ("repository_owner", "waltervargas"),
                ("ref", "refs/heads/main"),
                ("workflow_ref", "waltervargas/pong/.github/workflows/deploy.yml@refs/heads/main"),
                ("actor", "waltervargas"),
                ("environment", ""),
                ("runner_environment", "github-hosted"),
            ]
            .into_iter()
            .map(|(a, b)| (a.to_string(), b.to_string()))
            .collect(),
        }
    }

    const FX: &str = "https://ai.walt3r.dev";

    fn allowed(e: &CedarEngine, p: &Principal, action: &str, r: &ResourceRef) -> bool {
        evaluate(e, p, action, r, false).is_ok()
    }

    fn res(t: &str, id: &str) -> ResourceRef {
        ResourceRef::new(t, id)
    }

    #[test]
    fn finxul_manages_finxul_objects() {
        let e = engine("");
        let f = finxul(FX);
        for (a, t, id) in [
            ("containers:create", "Container", "finxul-home-litellm"),
            ("containers:remove", "Container", "finxul-home-pg"),
            ("volumes:create", "Volume", "finxul-home-pgdata"),
            ("volumes:inspect", "Volume", "finxul-home-pgdata"),
            ("networks:create", "Network", "finxul-home"),
            ("secrets:create", "Secret", "finxul-ai-home-blog"),
            ("secrets:reveal", "Secret", "finxul-gw-home-master-key"),
            ("secrets:use", "Secret", "finxul-gw-home-master-key"),
            ("containers:list", "Container", "*"),
            ("secrets:list", "Secret", "*"),
        ] {
            assert!(allowed(&e, &f, a, &res(t, id)), "{a} {id}");
        }
    }

    #[test]
    fn finxul_cannot_touch_project_containers() {
        let e = engine("");
        assert!(!allowed(&e, &finxul(FX), "containers:remove", &res("Container", "waltervargas-pong-web")));
        assert!(!allowed(&e, &finxul(FX), "containers:stop", &res("Container", "waltervargas-pong-web")));
        assert!(!allowed(&e, &finxul(FX), "secrets:reveal", &res("Secret", "pong-db-password")));
    }

    #[test]
    fn finxul_restarts_labelled_consumers() {
        let e = engine("");
        let mut r = res("Container", "blog-summarizer");
        r.tags.insert("finxul.ai/project".into(), "home/blog".into());
        for a in ["containers:stop", "containers:start", "containers:restart"] {
            assert!(allowed(&e, &finxul(FX), a, &r), "{a}");
        }
        assert!(!allowed(&e, &finxul(FX), "containers:remove", &r));
    }

    #[test]
    fn finxul_pulls_only_pinned_images() {
        let e = engine("");
        let f = finxul(FX);
        let lit = "ghcr.io/berriai/litellm@sha256:a11ca32c8f069961d590a938c29c86ec4afafdb7c77690e8ef49de93b3bc4943";
        let pg = "docker.io/library/postgres@sha256:e80acae3f1109e8e4533618b594918936f2858c63afc7204c4773148a673add8";
        assert!(allowed(&e, &f, "images:pull", &res("Image", lit)));
        assert!(allowed(&e, &f, "images:inspect", &res("Image", pg)));
        assert!(!allowed(&e, &f, "images:pull", &res("Image", "ghcr.io/berriai/litellm:main-stable")));
        assert!(!allowed(&e, &f, "images:pull", &res("Image", "docker.io/library/alpine@sha256:2d8a11041a92082ba21e364dec73559ce44f1de69b60fa68315f6d3774e59117")));
    }

    #[test]
    fn wrong_issuer_service_denied() {
        let e = engine("");
        assert!(!allowed(&e, &finxul("https://evil"), "containers:list", &res("Container", "*")));
        assert!(!allowed(&e, &finxul("https://evil"), "secrets:reveal", &res("Secret", "finxul-ai-home-pong")));
    }

    #[test]
    fn workflow_never_reveals() {
        let broad = r#"permit(principal is Permitd::Workflow, action == Permitd::Action::"secrets:reveal", resource);"#;
        let e = engine(broad);
        assert!(!allowed(&e, &pong(), "secrets:reveal", &res("Secret", "finxul-ai-home-pong")));
        assert!(!allowed(&e, &pong(), "secrets:reveal", &res("Secret", "pong-db")));
    }

    #[test]
    fn workflow_uses_only_finxul_ai_keys() {
        let broad = r#"permit(principal is Permitd::Workflow, action == Permitd::Action::"secrets:use", resource);"#;
        let e = engine(broad);
        assert!(allowed(&e, &pong(), "secrets:use", &res("Secret", "finxul-ai-home-pong")));
        assert!(!allowed(&e, &pong(), "secrets:use", &res("Secret", "finxul-gw-home-master-key")));
    }

    #[test]
    fn workflow_cannot_touch_finxul_objects() {
        let broad = r#"permit(principal is Permitd::Workflow, action, resource);"#;
        let e = engine(broad);
        for (a, t, id) in [
            ("containers:create", "Container", "finxul-home-litellm"),
            ("containers:exec", "Container", "finxul-home-litellm"),
            ("volumes:remove", "Volume", "finxul-home-pgdata"),
            ("secrets:remove", "Secret", "finxul-ai-home-pong"),
        ] {
            assert!(!allowed(&e, &pong(), a, &res(t, id)), "{a} {id}");
        }
    }

    #[test]
    fn existing_pong_policy_still_allows_pong_deploy() {
        let e = engine("");
        assert!(allowed(&e, &pong(), "containers:create", &res("Container", "waltervargas-pong-web")));
        assert!(allowed(&e, &pong(), "containers:start", &res("Container", "waltervargas-pong-web")));
        assert!(allowed(&e, &pong(), "images:pull", &res("Image", "ghcr.io/waltervargas/pong:latest")));
        // The pong policy doesn't grant secrets:use, so it can't mount a Finxul key.
        assert!(!allowed(&e, &pong(), "secrets:use", &res("Secret", "finxul-ai-home-pong")));
    }

    #[test]
    fn pong_attaches_own_objects_and_apps_network_only() {
        let e = engine("");
        assert!(allowed(&e, &pong(), "networks:use", &res("Network", "apps")));
        assert!(allowed(&e, &pong(), "volumes:use", &res("Volume", "waltervargas-pong-data")));
        assert!(allowed(&e, &pong(), "pods:use", &res("Pod", "waltervargas-pong-main")));
        assert!(!allowed(&e, &pong(), "networks:use", &res("Network", "finxul-home-net")));
        assert!(!allowed(&e, &pong(), "volumes:use", &res("Volume", "karenbolon-transcendence-data")));
    }

    #[test]
    fn workflow_never_creates_unconfined_even_with_broad_permit() {
        let e = engine(r#"permit(principal is Permitd::Workflow, action, resource);"#);
        for (t, id) in [("Container", "waltervargas-pong-web"), ("Pod", "waltervargas-pong-p"), ("Volume", "waltervargas-pong-v")] {
            assert!(!allowed(&e, &pong(), "create:unconfined", &res(t, id)), "{t}");
        }
        assert!(!allowed(&e, &pong(), "volumes:use", &res("Volume", "finxul-home-pgdata")));
    }

    #[test]
    fn finxul_attaches_finxul_objects_but_is_not_unconfined() {
        let e = engine("");
        let f = finxul("https://ai.walt3r.dev");
        assert!(allowed(&e, &f, "volumes:use", &res("Volume", "finxul-home-pgdata")));
        assert!(allowed(&e, &f, "networks:use", &res("Network", "finxul-home-net")));
        assert!(!allowed(&e, &f, "networks:use", &res("Network", "apps")));
        assert!(!allowed(&e, &f, "create:unconfined", &res("Container", "finxul-home-litellm")));
    }
}
