//! JS primitives shared by both synchronous ports. Property reads can invoke
//! user getters, so bindings for reads propagate exceptions across the ABI.
use crate::bitcoin_read::Failure;
pub use js_sys::{Array, JsString, Reflect};
use wasm_bindgen::{prelude::*, JsCast};

#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(js_name = Object)]
    pub type Object;
    #[wasm_bindgen(constructor)]
    pub fn new() -> Object;
    #[wasm_bindgen(static_method_of = Object, js_name = keys, catch)]
    fn keys(value: &JsValue) -> Result<Array, JsValue>;
    #[wasm_bindgen(method, indexing_getter, catch)]
    pub fn get(this: &Object, key: &str) -> Result<JsValue, JsValue>;
    #[wasm_bindgen(method, indexing_setter)]
    pub fn set(this: &Object, key: &str, value: &JsValue);
    #[wasm_bindgen(method, getter, structural)]
    pub fn length(this: &Object) -> usize;
    #[wasm_bindgen(js_name = Uint8Array)]
    pub type Uint8Array;
    #[wasm_bindgen(constructor)]
    pub fn view(buffer: &JsValue, offset: usize, length: usize) -> Uint8Array;
    #[wasm_bindgen(constructor, catch)]
    pub fn snapshot(source: &Uint8Array) -> Result<Uint8Array, JsValue>;
    #[wasm_bindgen(method, final, js_name = set, catch)]
    pub fn copy_from(this: &Uint8Array, source: &Uint8Array) -> Result<(), JsValue>;
    #[wasm_bindgen(method, getter, final, js_name = byteLength)]
    pub fn byte_length(this: &Uint8Array) -> usize;
    #[wasm_bindgen(js_name = structuredClone, catch)]
    pub fn clone_value(value: &JsValue) -> Result<JsValue, JsValue>;
    #[wasm_bindgen(js_namespace = JSON, js_name = stringify)]
    pub fn quote(value: &JsValue) -> String;
}
impl From<Failure> for JsValue {
    fn from(failure: Failure) -> Self {
        let error: JsValue = JsError::new(failure.message()).into();
        if let Some(code) = failure.code() {
            error.unchecked_ref::<Object>().set("code", &code.into());
        }
        error
    }
}
pub fn plain_object(value: &JsValue) -> Result<bool, JsValue> {
    if !value.is_object() || value.is_array() {
        return Ok(false);
    }
    let proto = Reflect::get_prototype_of(value)?;
    Ok(proto.is_null() || proto == Reflect::get_prototype_of(&Object::new())?)
}
pub fn keys(value: &JsValue) -> Result<Array, JsValue> {
    Object::keys(value)
}
pub fn len(value: &JsValue) -> usize {
    value.unchecked_ref::<Object>().length()
}
pub fn elements(value: &JsValue) -> impl Iterator<Item = Result<JsValue, JsValue>> + '_ {
    (0..len(value)).map(|i| Reflect::get(value, &i.into()))
}
pub fn object<const N: usize>(fields: [(&str, JsValue); N]) -> Object {
    let obj = Object::new();
    for (key, value) in fields {
        obj.set(key, &value);
    }
    obj
}
pub fn array(values: impl IntoIterator<Item = JsValue>) -> JsValue {
    values.into_iter().collect::<Array>().into()
}
