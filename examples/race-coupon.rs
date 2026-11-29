// Tier-2 Stateful Request Guard: block concurrent double-spend / TOCTOU race bursts per authenticated user.
// Usage: murk-seal build --src examples/race-coupon.rs --finding F-RACE --tier 2 --route POST:/api/coupons/redeem
#[no_mangle]
pub extern "C" fn on_request() -> i32 {
    let mut sub = [0u8; 64];
    if let Some(u) = field(FIELD_JWT_CLAIM, b"sub", &mut sub) {
        if !acquire_lease(u, 2000) {
            return block(409, b"concurrent redemption blocked");
        }
    }
    0
}
