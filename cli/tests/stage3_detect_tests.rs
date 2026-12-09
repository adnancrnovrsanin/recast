use std::path::{Path, PathBuf};
use recast::components::detect::{detect_runtime, resolve_wrapper, ArtifactView, ImageConfigView};
use recast::schema::component::ComponentRole::{self, *};

fn case(name: &str) -> PathBuf { Path::new(env!("CARGO_MANIFEST_DIR")).join("../fixtures/stage3_samples/sources").join(name) }
fn s(v: &[&str]) -> Vec<String> { v.iter().map(|x| x.to_string()).collect() }

#[test]
fn source_rules_table() {
    let table: [(&str, &str, ComponentRole, &str, Option<&str>); 12] = [
        ("node-vite", "web:node", Frontend, "javascript", Some("vite")),
        ("node-next", "web:node", Frontend, "javascript", Some("next")),
        ("node-express", "web:node", Api, "javascript", Some("express")),
        ("python-fastapi", "web:python", Api, "python", Some("fastapi")),
        ("python-django", "web:python", Api, "python", Some("django")),
        ("jvm-spring", "web:jvm", Api, "java", Some("spring-boot")),
        ("jvm-gradle", "web:jvm", Api, "java", Some("spring-boot")),
        ("dotnet-aspnet", "web:dotnet", Api, "csharp", Some("aspnetcore")),
        ("go-api", "web:native", Api, "go", None),
        ("rust-api", "web:native", Api, "rust", Some("axum")),
        ("php-app", "web:source", Api, "php", Some("laravel")),
        ("static-site", "web:static", Frontend, "javascript", None),
    ];
    for (name, sub, role, lang, fw) in table {
        let root = case(name);
        let d = detect_runtime(&ArtifactView { root: Some(&root), image: None });
        assert_eq!((d.subprofile.as_str(), d.role, d.runtime.language.as_str(), d.runtime.framework.as_deref()), (sub, role, lang, fw), "{name}");
        assert!(!d.runtime.evidence.is_empty(), "{name}");
    }
}

#[test]
fn datastore_proxy_and_unknown_from_image_or_empty_root() {
    let pg = ImageConfigView { image_ref: Some("postgres:16-alpine".into()), ..Default::default() };
    let d = detect_runtime(&ArtifactView { root: None, image: Some(&pg) });
    assert_eq!((d.subprofile.as_str(), d.role), ("web:datastore", Datastore));
    let ds = d.datastore.unwrap();
    assert_eq!((ds.engine.as_str(), ds.version.as_deref()), ("postgres", Some("16")));
    let mq = ImageConfigView { image_ref: Some("docker.io/library/rabbitmq:3".into()), ..Default::default() };
    assert_eq!(detect_runtime(&ArtifactView { root: None, image: Some(&mq) }).role, Broker);
    let nginx = ImageConfigView { image_ref: Some("nginx:1.27-alpine".into()), ..Default::default() };
    assert_eq!(detect_runtime(&ArtifactView { root: None, image: Some(&nginx) }).subprofile, "web:proxy");
    let empty = tempfile::TempDir::new().unwrap();
    let d = detect_runtime(&ArtifactView { root: Some(empty.path()), image: None });
    assert_eq!((d.subprofile.as_str(), d.role, d.runtime.language.as_str()), ("web:source", Unknown, "unknown"));
}

#[test]
fn wrapper_entrypoints_resolve() {
    let root = case("entrypoint-script");
    assert_eq!(resolve_wrapper(&s(&["/docker-entrypoint.sh"]), Some(&root)), s(&["java", "-jar", "/app/app.jar"]));
    assert_eq!(resolve_wrapper(&s(&["sh", "-c", "node server.js --port 3000"]), None), s(&["node", "server.js", "--port", "3000"]));
    assert_eq!(resolve_wrapper(&s(&["tini", "--", "python", "app.py"]), None), s(&["python", "app.py"]));
    let img = ImageConfigView { entrypoint: s(&["dotnet", "Shop.Api.dll"]), ..Default::default() };
    assert_eq!(detect_runtime(&ArtifactView { root: None, image: Some(&img) }).subprofile, "web:dotnet");
}
