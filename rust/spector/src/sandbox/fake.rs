//! A sandbox for tests: the "program" is a function of the request, run in this process on a
//! throwaway directory with the layout of the real sandbox (its canary, out and working
//! directories), so that an attack, its oracle and its controls run end to end.

use std::path::{Path, PathBuf};

use super::{services, Sandbox, StageError};
use crate::driver::{RequestSpec, Response};

/// What the program does with a request: its answer, and whether the planned sink ran.
pub type Handler = Box<dyn FnMut(&RequestSpec, &Path) -> (Response, bool)>;

/// What a service beside the program does with a command run in its container (its command
/// line and standard input): what it printed, or why it failed.
pub type ServiceHandler = Box<dyn FnMut(services::Service, &[&str], Option<&str>) -> Result<String, String>>;

pub struct Fake {
    pub root: PathBuf,
    pub handler: Handler,
    /// The fingerprint a sink hit is recorded under.
    pub fingerprint: String,
    pub hits: Vec<String>,
    /// Every request the program was sent.
    pub sent: Vec<RequestSpec>,
    /// How the program is started: its settings, arguments, working directory and writable
    /// directories, and the source files written for it.
    pub env: Vec<(String, String)>,
    pub args: Vec<String>,
    pub workdir: Option<String>,
    pub writable: Vec<String>,
    pub sources: Vec<(String, String)>,
    /// The services running beside the program, and what they answer.
    pub provided: Vec<services::Service>,
    pub service: Option<ServiceHandler>,
    /// The marker service's address, when the test gives the sandbox one, and the paths it
    /// was asked for.
    pub marker: Option<String>,
    pub marker_seen: Vec<String>,
    /// The program's page in a browser: the document it leaves for a URL, and the URLs its
    /// scripts request.
    pub page: Option<PageHandler>,
}

pub type PageHandler = Box<dyn FnMut(&str) -> (String, Vec<String>)>;

impl Fake {
    pub fn new(fingerprint: &str, handler: Handler) -> Fake {
        let root = crate::util::temp_dir("codeql-spector-fake").expect("a temporary directory");
        for directory in ["canary", "out", "app"] {
            std::fs::create_dir_all(root.join(directory)).expect("the sandbox layout");
        }
        Fake {
            root,
            handler,
            fingerprint: fingerprint.to_string(),
            hits: Vec::new(),
            sent: Vec::new(),
            env: Vec::new(),
            args: Vec::new(),
            workdir: None,
            writable: Vec::new(),
            sources: Vec::new(),
            provided: Vec::new(),
            service: None,
            marker: None,
            marker_seen: Vec::new(),
            page: None,
        }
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

    fn update_source(&mut self, file: &str, content: &str) -> Result<(), StageError> {
        self.sources.retain(|(known, _)| known != file);
        self.sources.push((file.to_string(), content.to_string()));
        Ok(())
    }

    fn start(&mut self, _variant: &str) -> Result<(), StageError> {
        Ok(())
    }

    fn set_env(&mut self, key: &str, value: &str) {
        self.env.retain(|(known, _)| known != key);
        self.env.push((key.to_string(), value.to_string()));
    }

    fn settings(&self) -> Vec<(String, String)> {
        self.env.clone()
    }

    fn remove_env(&mut self, key: &str) {
        self.env.retain(|(known, _)| known != key);
    }

    fn set_args(&mut self, args: Vec<String>) {
        self.args = args;
    }

    fn set_workdir(&mut self, directory: String) {
        self.workdir = Some(directory);
    }

    fn add_writable(&mut self, directory: String) -> bool {
        if !self.writable.contains(&directory) {
            self.writable.push(directory);
        }
        true
    }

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

    fn run_in_service(&mut self, service: services::Service, command: &[&str], input: Option<&str>) -> Result<String, String> {
        match &mut self.service {
            Some(handler) if self.provided.contains(&service) => handler(service, command, input),
            _ => Err(format!("no {} service runs beside the program", service.name())),
        }
    }

    fn take_sink_hits(&mut self) -> Vec<String> {
        std::mem::take(&mut self.hits)
    }

    fn marker_paths(&mut self) -> Vec<String> {
        self.marker_seen.clone()
    }

    fn marker_base(&self, _public: bool) -> Option<String> {
        self.marker.clone()
    }

    fn render_url(&mut self, path: &str) -> Result<String, String> {
        let page = self.page.as_mut().ok_or("this runtime has no browser that reaches the program")?;
        let (document, requested) = page(path);
        if let Some(base) = &self.marker {
            for url in requested {
                if let Some(rest) = url.strip_prefix(base.as_str()) {
                    self.marker_seen.push(rest.to_string());
                }
            }
        }
        Ok(document)
    }

    fn logs(&mut self) -> String {
        String::new()
    }

    fn services(&self) -> Vec<services::Service> {
        self.provided.clone()
    }

    fn teardown(&mut self) {}
}
