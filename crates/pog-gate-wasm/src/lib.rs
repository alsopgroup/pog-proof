use pog_gate::{
    evaluate_action_with_state, evaluate_trace, Action, ActionTrace, LedgerState, Policy,
    SingleEvalResult, Verdict,
};
use serde::{Deserialize, Serialize};

#[derive(Deserialize)]
struct SingleEvalInput {
    policy: Policy,
    #[serde(default)]
    state: LedgerState,
    action: Action,
}

#[derive(Deserialize)]
struct TraceEvalInput {
    policy: Policy,
    trace: ActionTrace,
}

#[derive(Serialize)]
#[serde(untagged)]
enum WasmResponse<T: Serialize> {
    Ok { ok: bool, result: T },
    Err { ok: bool, error: String },
}

#[no_mangle]
pub extern "C" fn pog_alloc(len: usize) -> *mut u8 {
    let mut buf = Vec::<u8>::with_capacity(len);
    let ptr = buf.as_mut_ptr();
    std::mem::forget(buf);
    ptr
}

#[no_mangle]
pub unsafe extern "C" fn pog_dealloc(ptr: *mut u8, len: usize) {
    if !ptr.is_null() && len > 0 {
        let _ = Vec::from_raw_parts(ptr, len, len);
    }
}

fn write_json_response<T: Serialize>(resp: &WasmResponse<T>) -> u64 {
    let bytes = serde_json::to_vec(resp)
        .unwrap_or_else(|e| format!("{{\"ok\":false,\"error\":\"serialize: {}\"}}", e).into_bytes());
    let len = bytes.len();
    let boxed = bytes.into_boxed_slice();
    let ptr = Box::into_raw(boxed) as *mut u8 as usize;
    ((ptr as u64) << 32) | (len as u64)
}

#[no_mangle]
pub unsafe extern "C" fn pog_evaluate_single(req_ptr: *const u8, req_len: usize) -> u64 {
    let slice = std::slice::from_raw_parts(req_ptr, req_len);
    match serde_json::from_slice::<SingleEvalInput>(slice) {
        Ok(input) => {
            let result: SingleEvalResult =
                evaluate_action_with_state(&input.policy, &input.state, &input.action);
            write_json_response(&WasmResponse::Ok { ok: true, result })
        }
        Err(err) => write_json_response::<SingleEvalResult>(&WasmResponse::Err {
            ok: false,
            error: format!("invalid request JSON: {}", err),
        }),
    }
}

#[no_mangle]
pub unsafe extern "C" fn pog_evaluate_trace(req_ptr: *const u8, req_len: usize) -> u64 {
    let slice = std::slice::from_raw_parts(req_ptr, req_len);
    match serde_json::from_slice::<TraceEvalInput>(slice) {
        Ok(input) => {
            let result: Verdict = evaluate_trace(&input.policy, &input.trace);
            write_json_response(&WasmResponse::Ok { ok: true, result })
        }
        Err(err) => write_json_response::<Verdict>(&WasmResponse::Err {
            ok: false,
            error: format!("invalid trace JSON: {}", err),
        }),
    }
}
