//! A sandbox for tests: the "program" is a function of the request, run in this process on a
//! throwaway directory with the layout of the real sandbox (its canary, out and working
//! directories), so that an attack, its oracle and its controls run end to end.

use std::path::{Path, PathBuf};

use super::{services, Sandbox, StageError};
use crate::driver::{RequestSpec, Response};

/// What the program does with a request: its answer, and whether the planned sink ran.
pub type Handler = Box<dyn FnMut(&RequestSpec, &Path) -> (Response, bool)>;

pub struct Fake {
    pub root: PathBuf,
    pub handler: Handler,
    /// The fingerprint a sink hit is recorded under.
    pub fingerprint: String,
    pub hits: Vec<String>,
    /// Every request the program was sent.
    pub sent: Vec<RequestSpec>,
}

impl Fake {
    pub fn new(fingerprint: &str, handler: Handler) -> Fake {
        let root = crate::util::temp_dir("rustspector-fake").expect("a temporary directory");
        for directory in ["canary", "out", "app"] {
            std::fs::create_dir_all(root.join(directory)).expect("the sandbox layout");
        }
        Fake { root, handler, fingerprint: fingerprint.to_string(), hits: Vec::new(), sent: Vec::new() }
    }

    /// A response with this status and body.
    pub fn answer(status: u16, body: impl Into<String>) -> Response {
        Response { status, body: body.into(), ..Response::default() }
    }

    /// The decoded value of a query parameter of `spec`.
    pub fn query(spec: &RequestSpec, name: &str) -> Option<String> {
        let (_, query) = spec.path.split_once('?')?;
        query.split('&').find_map(|pair| {
            let (key, value) = pair.split_once('=')?;
            (crate::util::percent_decode(key) == name).then(|| crate::util::percent_decode(value))
        })
    }
}

impl Drop for Fake {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

impl Sandbox for Fake {
    fn runtime(&self) -> &'static str {
        "fake"
    }

    fn build(&mut self, _variant: &str) -> Result<(), StageError> {
        Ok(())
    }

    fn update_source(&mut self, _file: &str, _content: &str) -> Result<(), StageError> {
        Ok(())
    }

    fn start(&mut self, _variant: &str) -> Result<(), StageError> {
        Ok(())
    }

    fn set_env(&mut self, _key: &str, _value: &str) {}

    fn remove_env(&mut self, _key: &str) {}

    fn set_args(&mut self, _args: Vec<String>) {}

    fn set_workdir(&mut self, _directory: String) {}

    fn alive(&mut self) -> bool {
        true
    }

    fn send(&mut self, spec: &RequestSpec) -> Response {
        self.sent.push(spec.clone());
        let app = self.root.join("app");
        let (response, ran) = (self.handler)(spec, &app);
        if ran {
            self.hits.push(self.fingerprint.clone());
        }
        response
    }

    fn canary_dir(&self) -> String {
        self.root.join("canary").to_string_lossy().into_owned()
    }

    fn out_dir(&self) -> String {
        self.root.join("out").to_string_lossy().into_owned()
    }

    fn app_dir(&self) -> String {
        self.root.join("app").to_string_lossy().into_owned()
    }

    fn plant(&mut self, name: &str, content: &str, _executable: bool) -> Result<String, String> {
        let path = self.root.join("canary").join(name);
        std::fs::write(&path, content).map_err(|error| error.to_string())?;
        Ok(path.to_string_lossy().into_owned())
    }

    fn plant_dir(&mut self, name: &str) -> Result<String, String> {
        let path = self.root.join("canary").join(name);
        std::fs::create_dir_all(&path).map_err(|error| error.to_string())?;
        Ok(path.to_string_lossy().into_owned())
    }

    fn list_dir(&mut self, path: &str) -> Option<Vec<String>> {
        let entries = std::fs::read_dir(path).ok()?;
        Some(entries.flatten().map(|entry| entry.file_name().to_string_lossy().into_owned()).collect())
    }

    fn plant_in_app(&mut self, relative: &str, content: &str) -> Result<(), String> {
        let path = self.root.join("app").join(relative);
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        std::fs::write(path, content).map_err(|error| error.to_string())
    }

    fn read_file(&mut self, path: &str) -> Option<String> {
        std::fs::read_to_string(path).ok()
    }

    fn list_out(&mut self) -> Vec<String> {
        self.list_dir(&self.out_dir()).unwrap_or_default()
    }

    fn find_in_app(&mut self, _needle: &str) -> Vec<String> {
        Vec::new()
    }

    fn take_sink_hits(&mut self) -> Vec<String> {
        std::mem::take(&mut self.hits)
    }

    fn marker_paths(&mut self) -> Vec<String> {
        Vec::new()
    }

    fn marker_base(&self, _public: bool) -> Option<String> {
        None
    }

    fn logs(&mut self) -> String {
        String::new()
    }

    fn services(&self) -> Vec<services::Service> {
        Vec::new()
    }

    fn teardown(&mut self) {}
}
