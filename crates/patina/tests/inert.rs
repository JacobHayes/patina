//! The SDK outside Patina: every call is answered locally.

#[test]
fn every_call_is_inert_outside_patina() {
    assert!(!patina_dst::is_simulated());
    #[cfg(not(feature = "enforce"))]
    {
        patina_dst::always!(false, "inert-always", "detail {}", 1);
        patina_dst::unreachable!("inert-unreachable");
        patina_dst::violation("inert-violation", "detail");
    }
    #[cfg(feature = "enforce")]
    patina_dst::always!(true, "inert-always-ok", "detail {}", 1);
    patina_dst::sometimes!(true, "inert-sometimes");
    patina_dst::reachable!("inert-reachable");
    assert!(!patina_dst::buggify!("inert-buggify"));
    assert_eq!(patina_dst::knob!("inert-knob", 7, 1, 100), 7);
    assert!(!patina_dst::delay!("inert-delay"));
    patina_dst::mark("inert-mark");
}
