//! An in-process stub service for tests: routes by method and path, records requests.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use serde_json::Value;

use futures::future::BoxFuture;

use super::http::{HttpClient, HttpRequest, HttpResponse, Method};
use crate::entity::Entity;
use crate::entity::patch::{apply_patches, parse_patch_list};
use crate::Result;

type Handler = Box<dyn Fn(&HttpRequest) -> HttpResponse + Send + Sync>;
/// Method, path, whether the path is a prefix, handler.
type Route = (Method, String, bool, Arc<Handler>);

#[derive(Default)]
pub(crate) struct StubHttp {
    routes: Mutex<Vec<Route>>,
    requests: Mutex<Vec<HttpRequest>>,
}

impl StubHttp {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(StubHttp::default())
    }

    /// Routes `method path` (exact path, query ignored); later routes win.
    pub(crate) fn on(&self, method: Method, path: &str, handler: impl Fn(&HttpRequest) -> HttpResponse + Send + Sync + 'static) {
        self.routes.lock().unwrap().push((method, path.to_string(), false, Arc::new(Box::new(handler))));
    }

    /// Routes every path that starts with `prefix`; later routes win.
    pub(crate) fn on_prefix(&self, method: Method, prefix: &str, handler: impl Fn(&HttpRequest) -> HttpResponse + Send + Sync + 'static) {
        self.routes.lock().unwrap().push((method, prefix.to_string(), true, Arc::new(Box::new(handler))));
    }

    pub(crate) fn requests(&self) -> Vec<HttpRequest> {
        self.requests.lock().unwrap().clone()
    }
}

impl HttpClient for StubHttp {
    fn send(&self, request: HttpRequest) -> BoxFuture<'_, Result<HttpResponse>> {
        self.requests.lock().unwrap().push(request.clone());
        let handler = {
            let routes = self.routes.lock().unwrap();
            let path = request.path().to_string();
            routes
                .iter()
                .rev()
                .find(|(m, p, prefix, _)| *m == request.method && if *prefix { path.starts_with(p.as_str()) } else { path == *p })
                .map(|(_, _, _, h)| h.clone())
        };
        let response = match handler {
            Some(h) => h(&request),
            None => HttpResponse::new(404, ""),
        };
        Box::pin(async move { Ok(response) })
    }
}

/// What a server stores for a transfer aggregate: the instance of its target
/// type, with attribute IDs replaced by their maps-to IDs (§7.6.3).
pub(crate) fn transfer_to_target(models: &crate::model::TypeModels, ta: &crate::model::TypeModel, e: &crate::entity::Entity) -> crate::entity::Entity {
    let target = ta.target_type_id.and_then(|t| models.get(&ta.app, t)).map(|m| m.as_ref());
    let mut out = crate::entity::Entity::new();
    for (k, v) in &e.0 {
        let Ok(id) = k.parse::<u64>() else { continue };
        if Some(id) == ta.system().id {
            out.set_raw(target.and_then(|t| t.system().id).unwrap_or(id), v.clone());
        } else if let Some(vm) = ta.value(id) {
            out.set_raw(vm.transferred_attribute_id.unwrap_or(id), v.clone());
        } else if let Some(am) = ta.association(id) {
            let mapped = am.transferred_attribute_id.unwrap_or(id);
            match models.resolve(ta, am) {
                Ok(sub) if sub.target_type_id.is_some() => {
                    out.set_aggregates(mapped, e.aggregates(id).iter().map(|a| transfer_to_target(models, sub, a)).collect());
                }
                _ => {
                    out.set_raw(mapped, v.clone());
                }
            }
        }
    }
    out
}

pub(crate) type Store = Arc<Mutex<BTreeMap<String, Value>>>;

pub(crate) fn json_response(v: Value) -> HttpResponse {
    HttpResponse::new(200, serde_json::to_vec(&v).unwrap())
}

pub(crate) fn body(req: &HttpRequest) -> Value {
    if req.method == Method::Get {
        return serde_json::from_str(&req.query("_body").unwrap_or_else(|| "null".into())).unwrap();
    }
    serde_json::from_slice(req.body.as_ref().unwrap()).unwrap()
}

/// Element or list-element storage under `/rest/<app>/<resource>`: GET one or a
/// list, POST (IDs `N0`, `N1`, …), PATCH applying patch lists, DELETE.
pub(crate) fn crud(stub: &StubHttp, models: &Arc<crate::model::TypeModels>, app: &str, type_id: u64, list: Option<&str>) -> Store {
    let model = models.require(app, type_id).unwrap().clone();
    let id_attr = model.system().id.unwrap();
    let base = format!("/rest/{app}/{}", model.resource_name());
    let store: Store = Arc::default();
    let s = store.clone();
    let list_owned = list.map(str::to_string);
    let post = Arc::new(move |req: &HttpRequest| {
        let mut v = body(req);
        let mut s = s.lock().unwrap();
        let id = format!("N{}", s.len());
        v[id_attr.to_string()] = match &list_owned {
            Some(l) => serde_json::json!([l, id]),
            None => serde_json::json!(id),
        };
        s.insert(id.clone(), v);
        json_response(serde_json::json!({"1": "0", "2": id}))
    });
    // Element types post to the resource itself, list elements to `<resource>/<list>`.
    let p2 = post.clone();
    stub.on(Method::Post, &base, move |req| p2(req));
    stub.on_prefix(Method::Post, &format!("{base}/"), move |req| post(req));
    let s = store.clone();
    let list_owned = list.map(str::to_string);
    stub.on_prefix(Method::Get, &format!("{base}/"), move |req| {
        let last = req.path().rsplit('/').next().unwrap().to_string();
        let s = s.lock().unwrap();
        if list_owned.as_deref() == Some(last.as_str()) {
            return json_response(serde_json::json!(s.values().collect::<Vec<_>>()));
        }
        s.get(&last).map_or_else(|| HttpResponse::new(404, ""), |v| json_response(v.clone()))
    });
    let (s, m, md) = (store.clone(), models.clone(), model.clone());
    stub.on_prefix(Method::Patch, &format!("{base}/"), move |req| {
        let id = req.path().rsplit('/').next().unwrap().to_string();
        let patches = parse_patch_list(&Entity::from_wire(body(req)).unwrap()).unwrap();
        let mut s = s.lock().unwrap();
        let mut e = Entity::from_wire(s[&id].clone()).unwrap();
        apply_patches(&m, &md, &mut e, &patches).unwrap();
        s.insert(id, e.into_value());
        HttpResponse::new(200, "")
    });
    let s = store.clone();
    stub.on_prefix(Method::Delete, &format!("{base}/"), move |req| {
        let mut s = s.lock().unwrap();
        match req.query("ids") {
            Some(ids) => ids.split(',').for_each(|i| {
                s.remove(i);
            }),
            None => {
                s.remove(req.path().rsplit('/').next().unwrap());
            }
        }
        HttpResponse::new(200, "")
    });
    store
}

/// Service calls by `METHOD service`.
pub(crate) fn record(stub: &StubHttp, method: Method, path: &str, response: Value) -> Store {
    let store: Store = Arc::default();
    let s = store.clone();
    stub.on(method, path, move |req| {
        let mut s = s.lock().unwrap();
        let n = s.len();
        s.insert(format!("{n:03}"), body(req));
        if response.is_null() { HttpResponse::new(200, "") } else { json_response(response.clone()) }
    });
    store
}

pub(crate) fn last(store: &Store) -> Value {
    store.lock().unwrap().values().last().cloned().unwrap()
}

