use super::*;

#[test]
fn reads_ima_order_and_digest_metadata() {
    let log = concat!(
        "10 abc ima-ng sha256:def boot_aggregate\n",
        "10 123 ima-ng sha256:456 /lib/modules/6.8.0/kernel/example.ko\n"
    );
    let entries = Attester::parse_ima_measurements(log.as_bytes()).unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].name, "boot_aggregate");
    assert_eq!(entries[1].name, "example.ko");
    assert_eq!(entries[1].pcr, 10);
    assert_eq!(entries[1].template_hash, "123");
    assert_eq!(entries[1].filedata_alg, "sha256");
    assert_eq!(entries[1].filedata_hash, "456");
    assert_eq!(
        entries[1].filename_hint,
        "/lib/modules/6.8.0/kernel/example.ko"
    );
    let order = Attester::module_load_order(&entries);
    assert_eq!(order.kernel, "6.8.0");
    assert_eq!(order.order, ["boot_aggregate", "example.ko"]);
}

#[test]
fn rejects_empty_truncated_and_unsupported_measurements() {
    for log in [
        "",
        "\n",
        "10 abc ima-ng\n",
        "10 abc ima-ng invalid /file\n",
        "10 abc ima-buf sha256:def /file\n",
        "bad abc ima-ng sha256:def /file\n",
    ] {
        assert!(
            Attester::parse_ima_measurements(log.as_bytes()).is_err(),
            "{log:?}"
        );
    }
}

#[test]
fn reads_ima_sig_without_reconstructing_or_dropping_its_template_hash() {
    let entries = Attester::parse_ima_measurements(
        "10 abc ima-sig sha256:def /lib/module.ko 030204...\n".as_bytes(),
    )
    .unwrap();
    assert_eq!(entries[0].ima_template, "ima-sig");
    assert_eq!(entries[0].template_hash, "abc");
}

#[test]
fn creates_private_keys_with_owner_only_permissions() {
    let rsa = Rsa::generate(2048).unwrap();
    let key = PKey::from_rsa(rsa).unwrap();
    let path = std::env::temp_dir().join(format!(
        "attestor-key-test-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    write_private_key(&path, &key).unwrap();
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(write_private_key(&path, &key).is_err());
    let saved = PKey::private_key_from_pem(&fs::read(&path).unwrap()).unwrap();
    assert!(saved.public_eq(&key));
    fs::remove_file(path).unwrap();
}

#[test]
fn recovers_an_interrupted_generated_certificate_pair() {
    let directory = std::env::temp_dir().join(format!(
        "attestor-cert-recovery-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir(&directory).unwrap();
    let staging = directory.join(".attestor-certificate-initializing");
    fs::create_dir(&staging).unwrap();
    let (original_certificate, original_key) = generate_certificate("localhost").unwrap();
    write_private_key(&staging.join("private_key.pem"), &original_key).unwrap();
    fs::write(
        staging.join("certificate.pem"),
        original_certificate.to_pem().unwrap(),
    )
    .unwrap();
    fs::hard_link(
        staging.join("private_key.pem"),
        directory.join("private_key.pem"),
    )
    .unwrap();

    let (certificate, private_key) = prepare_certificate(&directory, Some("localhost")).unwrap();
    assert_eq!(
        certificate.to_der().unwrap(),
        original_certificate.to_der().unwrap()
    );
    assert!(certificate.public_key().unwrap().public_eq(&private_key));
    assert!(!staging.exists());
    let (reloaded, reloaded_key) = prepare_certificate(&directory, Some("localhost")).unwrap();
    assert_eq!(certificate.to_der().unwrap(), reloaded.to_der().unwrap());
    assert!(reloaded.public_key().unwrap().public_eq(&reloaded_key));
    fs::remove_dir_all(directory).unwrap();
}

#[test]
fn preserves_operator_repair_after_interrupted_initialization() {
    let directory = std::env::temp_dir().join(format!(
        "attestor-cert-repair-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir(&directory).unwrap();
    let staging = directory.join(".attestor-certificate-initializing");
    fs::create_dir(&staging).unwrap();
    let (staged_certificate, staged_key) = generate_certificate("localhost").unwrap();
    write_private_key(&staging.join("private_key.pem"), &staged_key).unwrap();
    fs::write(
        staging.join("certificate.pem"),
        staged_certificate.to_pem().unwrap(),
    )
    .unwrap();
    let final_key = directory.join("private_key.pem");
    fs::hard_link(staging.join("private_key.pem"), &final_key).unwrap();

    let (operator_certificate, operator_key) = generate_certificate("localhost").unwrap();
    fs::remove_file(&final_key).unwrap();
    write_private_key(&final_key, &operator_key).unwrap();
    let operator_key_bytes = fs::read(&final_key).unwrap();
    let error = prepare_certificate(&directory, Some("localhost"))
        .err()
        .expect("an unknown partial pair must be preserved");
    assert!(error.to_string().contains("operator-provided"));
    assert_eq!(fs::read(&final_key).unwrap(), operator_key_bytes);

    fs::write(
        directory.join("certificate.pem"),
        operator_certificate.to_pem().unwrap(),
    )
    .unwrap();
    let (certificate, private_key) = prepare_certificate(&directory, Some("localhost")).unwrap();
    assert_eq!(
        certificate.to_der().unwrap(),
        operator_certificate.to_der().unwrap()
    );
    assert!(certificate.public_key().unwrap().public_eq(&private_key));
    assert!(!staging.exists());
    fs::remove_dir_all(directory).unwrap();
}

#[test]
fn concurrent_first_starts_use_one_certificate_pair() {
    let directory = std::env::temp_dir().join(format!(
        "attestor-cert-concurrent-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir(&directory).unwrap();
    let held_lock = File::open(&directory).unwrap();
    held_lock.lock().unwrap();
    let ready = Arc::new(std::sync::Barrier::new(9));
    let (started_tx, started_rx) = std::sync::mpsc::channel();
    let (result_tx, result_rx) = std::sync::mpsc::channel();
    let mut workers = Vec::new();
    for _ in 0..8 {
        let path = directory.clone();
        let ready = Arc::clone(&ready);
        let started = started_tx.clone();
        let result = result_tx.clone();
        workers.push(std::thread::spawn(move || {
            ready.wait();
            started.send(()).unwrap();
            let certificate = prepare_certificate(&path, None)
                .unwrap()
                .0
                .to_der()
                .unwrap();
            result.send(certificate).unwrap();
        }));
    }
    ready.wait();
    for _ in 0..8 {
        started_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    }
    assert!(result_rx.recv_timeout(Duration::from_millis(100)).is_err());
    drop(held_lock);
    let first = result_rx.recv_timeout(Duration::from_secs(10)).unwrap();
    for _ in 1..8 {
        assert_eq!(
            first,
            result_rx.recv_timeout(Duration::from_secs(10)).unwrap()
        );
    }
    for worker in workers {
        worker.join().unwrap();
    }
    assert!(!directory
        .join(".attestor-certificate-initializing")
        .exists());
    fs::remove_dir_all(directory).unwrap();
}

#[test]
fn rejects_incomplete_operator_provided_certificate_pair() {
    let directory = std::env::temp_dir().join(format!(
        "attestor-cert-incomplete-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir(&directory).unwrap();
    fs::write(directory.join("private_key.pem"), b"operator material").unwrap();
    let error = prepare_certificate(&directory, None)
        .err()
        .expect("incomplete pair must be rejected");
    assert!(error.to_string().contains("must both exist"));
    assert_eq!(
        fs::read(directory.join("private_key.pem")).unwrap(),
        b"operator material"
    );
    fs::remove_dir_all(directory).unwrap();
}

#[test]
fn generated_certificate_has_requested_subject_alternative_name() {
    for hostname in ["collector.example.test", "127.0.0.1"] {
        let (certificate, private_key) = generate_certificate(hostname).unwrap();
        validate_leaf_certificate(&certificate).unwrap();
        let der = certificate.to_der().unwrap();
        let (_, parsed) = x509_parser::parse_x509_certificate(&der).unwrap();
        assert!(!parsed.basic_constraints().unwrap().unwrap().value.ca);
        assert!(certificate_covers_host(&certificate, hostname));
        assert!(!certificate_covers_host(&certificate, "other.example"));
        assert!(certificate.public_key().unwrap().public_eq(&private_key));
    }
}

#[actix_web::test]
async fn rejects_invalid_nonce_oversize_and_busy_before_tpm_access() {
    let (certificate, _) = generate_certificate("localhost").unwrap();
    let certificate = Arc::new(certificate);
    let algorithms = Arc::new(vec![vtpm::Algorithm::Sha256]);
    // Zero slots simulates an occupied collector without calling real TPM APIs.
    let collector = Arc::new(Semaphore::new(0));
    let app = actix_web::test::init_service(
        App::new()
            .wrap(actix_web::middleware::DefaultHeaders::new().add(("Cache-Control", "no-store")))
            .app_data(web::JsonConfig::default().limit(1024))
            .route(
                "/tee-report",
                web::post().to(move |data: web::Json<AttestationRequest>| {
                    tee_report_route(
                        data,
                        Arc::clone(&certificate),
                        Arc::clone(&algorithms),
                        Arc::clone(&collector),
                    )
                }),
            )
            .route(
                "/tee-report",
                web::head().to(|| async { HttpResponse::NoContent().finish() }),
            ),
    )
    .await;
    let probe = actix_web::test::TestRequest::default()
        .method(actix_web::http::Method::HEAD)
        .uri("/tee-report")
        .to_request();
    let response = actix_web::test::call_service(&app, probe).await;
    assert_eq!(response.status().as_u16(), 204);
    for (nonce, expected) in [
        ("bad!".to_string(), 400),
        (base64::encode([0; 32]), 503),
        ("x".repeat(2048), 413),
    ] {
        let request = actix_web::test::TestRequest::post()
            .uri("/tee-report")
            .set_json(serde_json::json!({"nonce":nonce}))
            .to_request();
        let response = actix_web::test::call_service(&app, request).await;
        assert_eq!(response.status().as_u16(), expected);
        assert_eq!(response.headers().get("cache-control").unwrap(), "no-store");
    }
}

#[test]
fn rejects_cached_ca_certificate() {
    let (leaf, key) = generate_certificate("localhost").unwrap();
    let mut builder = X509::builder().unwrap();
    builder.set_version(2).unwrap();
    builder.set_subject_name(leaf.subject_name()).unwrap();
    builder.set_issuer_name(leaf.issuer_name()).unwrap();
    builder.set_pubkey(&key).unwrap();
    builder.set_not_before(leaf.not_before()).unwrap();
    builder.set_not_after(leaf.not_after()).unwrap();
    builder
        .append_extension(BasicConstraints::new().critical().ca().build().unwrap())
        .unwrap();
    builder.sign(&key, MessageDigest::sha256()).unwrap();
    let error = validate_leaf_certificate(&builder.build()).unwrap_err();
    assert!(error.to_string().contains("CA:TRUE"));
}
