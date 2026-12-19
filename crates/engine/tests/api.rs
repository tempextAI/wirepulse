use serde::{Serialize, de::DeserializeOwned};
use tokio::sync::watch;
use wirepulse_engine::{
    Diagnostics, Error, IpFamily, LoadedLatency, Measurement, Profile, Progress, Route, measure,
    measure_with_loaded_latency, measure_with_loaded_latency_and_ip_family, payload, probe,
};

#[test]
fn sdk_contract() -> Result<(), Error> {
    fn record<T: Serialize + DeserializeOwned + Clone + std::fmt::Debug + Default>() {}
    fn error<T: std::error::Error + Send + Sync>() {}
    fn operation<T>(_: impl Future<Output = Result<T, Error>> + Send) {}
    record::<Measurement>();
    record::<Diagnostics>();
    record::<LoadedLatency>();
    record::<Progress>();
    record::<Profile>();
    error::<Error>();
    // Type check without polling either public-network operation.
    operation::<Measurement>(measure(
        25,
        true,
        false,
        watch::channel(Progress::default()).0,
    ));
    operation::<Measurement>(Route::Hillsboro.measure(
        50,
        true,
        false,
        watch::channel(Progress::default()).0,
    ));
    operation::<Measurement>(measure_with_loaded_latency(
        25,
        true,
        watch::channel(Progress::default()).0,
    ));
    operation::<Measurement>(measure_with_loaded_latency_and_ip_family(
        25,
        true,
        IpFamily::V4,
        watch::channel(Progress::default()).0,
    ));
    operation::<Measurement>(Route::Hillsboro.measure_with_ip_family(
        50,
        true,
        false,
        IpFamily::V6,
        watch::channel(Progress::default()).0,
    ));
    operation::<()>(probe());
    assert_eq!(Progress::default().phase, "idle");
    for (down, up) in [(25, 10), (50, 20), (100, 25)] {
        assert_eq!(payload(down)?, (down, up));
    }
    for invalid in [0, 1, 26, 101, u32::MAX] {
        assert!(payload(invalid).is_err());
    }
    Ok(())
}

#[tokio::test]
async fn invalid_size_fails_before_connecting_or_publishing_progress() {
    let (tx, rx) = watch::channel(Progress::default());
    let result = measure(0, false, true, tx.clone()).await;
    assert!(matches!(result, Err(Error::InvalidSize)));
    let loaded = measure_with_loaded_latency(26, true, tx.clone()).await;
    assert!(matches!(loaded, Err(Error::InvalidSize)));
    let regional = Route::Hillsboro.measure(26, false, false, tx).await;
    assert!(matches!(regional, Err(Error::InvalidSize)));
    assert_eq!(rx.borrow().phase, "idle");
}

#[test]
fn old_measurements_do_not_invent_diagnostics() -> Result<(), serde_json::Error> {
    let mut row = serde_json::to_value(Measurement::default())?;
    let removed = row
        .as_object_mut()
        .and_then(|fields| fields.remove("diagnostics"));
    assert!(removed.is_some());
    let old: Measurement = serde_json::from_value(row.clone())?;
    assert!(old.diagnostics.is_none());
    row["diagnostics"] = serde_json::json!({"download_ms":"invalid"});
    assert!(serde_json::from_value::<Measurement>(row).is_err());
    Ok(())
}

#[test]
fn routes_accept_only_fixed_ids_and_bound_each_payload() -> Result<(), Error> {
    assert_eq!(Route::default(), Route::Cloudflare);
    assert_eq!(Route::Cloudflare.label(), "Cloudflare");
    assert_eq!(Route::Hillsboro.label(), "Hillsboro, OR");
    let expected = [
        (Route::Cloudflare, "cloudflare"),
        (Route::Hillsboro, "hil"),
        (Route::Ashburn, "ash"),
        (Route::Nuremberg, "nbg1"),
        (Route::Helsinki, "hel1"),
        (Route::Singapore, "sin"),
        (Route::Falkenstein, "fsn1"),
    ];
    assert_eq!(Route::ALL, expected.map(|(route, _)| route));
    for (route, id) in expected {
        assert_eq!(route.id(), id);
        assert_eq!(id.parse::<Route>(), Ok(route));
        assert!(!route.label().is_empty());
        if route == Route::Cloudflare {
            assert_eq!(route.download_host(), "speed.cloudflare.com");
            assert_eq!(route.upload_host(), "speed.cloudflare.com");
            assert_eq!(route.payload(50)?, (50, 20));
            assert_eq!(route.payload(100)?, (100, 25));
        } else {
            let expected_upload = match route {
                Route::Hillsboro => "laxspeed.sharktech.net",
                Route::Ashburn => "chispeed.sharktech.net",
                Route::Nuremberg | Route::Falkenstein => "speedtest.cesnet.cz",
                Route::Helsinki => "amsspeed.sharktech.net",
                Route::Singapore => "librespeed.a573.net",
                Route::Cloudflare => "speed.cloudflare.com",
            };
            assert_eq!(route.download_host(), format!("{id}-speed.hetzner.com"));
            assert_eq!(route.upload_host(), expected_upload);
            assert_eq!(route.payload(50)?, (50, 15));
            assert_eq!(route.payload(100)?, (100, 15));
        }
        assert_eq!(route.payload(25)?, (25, 10));
        assert!(matches!(route.payload(26), Err(Error::InvalidSize)));
    }
    for invalid in [
        "",
        "HIL",
        " hil",
        "ash/",
        "nbg",
        "127.0.0.1",
        "https://example.invalid",
        "sin\n",
    ] {
        assert!(invalid.parse::<Route>().is_err());
    }
    Ok(())
}
