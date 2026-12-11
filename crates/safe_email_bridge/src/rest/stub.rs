//! An in-process stub service for tests: routes by method and path, records requests.

use std::sync::{Arc, Mutex};

use futures::future::BoxFuture;

use super::http::{HttpClient, HttpRequest, HttpResponse, Method};
use crate::Result;

type Handler = Box<dyn Fn(&HttpRequest) -> HttpResponse + Send + Sync>;

#[derive(Default)]
pub(crate) struct StubHttp {
    routes: Mutex<Vec<(Method, String, Arc<Handler>)>>,
    requests: Mutex<Vec<HttpRequest>>,
}

impl StubHttp {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(StubHttp::default())
    }

    /// Routes `method path` (exact path, query ignored); later routes win.
    pub(crate) fn on(&self, method: Method, path: &str, handler: impl Fn(&HttpRequest) -> HttpResponse + Send + Sync + 'static) {
        self.routes.lock().unwrap().push((method, path.to_string(), Arc::new(Box::new(handler))));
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
                .find(|(m, p, _)| *m == request.method && path == *p)
                .map(|(_, _, h)| h.clone())
        };
        let response = match handler {
            Some(h) => h(&request),
            None => HttpResponse::new(404, ""),
        };
        Box::pin(async move { Ok(response) })
    }
}
