//! An in-process stub service for tests: routes by method and path, records requests.

use std::sync::{Arc, Mutex};

use futures::future::BoxFuture;

use super::http::{HttpClient, HttpRequest, HttpResponse, Method};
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
