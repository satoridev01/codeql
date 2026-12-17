/**
 * Shared logic of the Go spector fact queries: the HTTP routes a program registers and the
 * request input each source reads, for the Go web frameworks the adapter knows.
 *
 * Every location a fact prints is `file:startLine:startCol-endLine:endCol`, the file relative to
 * the source root and the end column exclusive, as a SARIF region gives it, so that the adapter
 * can compare it with a region of the log directly.
 */

import go
private import semmle.go.dataflow.ExternalFlow as ExternalFlow

module Spector {
  /** Gets `l` printed the way a SARIF region gives it. */
  string span(Location l) {
    result =
      l.getFile().getRelativePath() + ":" + l.getStartLine() + ":" + l.getStartColumn() + "-" +
        l.getEndLine() + ":" + (l.getEndColumn() + 1)
  }

  /** Gets `s` with the separators of a fact message escaped. */
  bindingset[s]
  string esc(string s) { result = s.replaceAll("%", "%25").replaceAll(";", "%3B") }

  /** Gets the short name of the framework whose package is `base` (at any major version). */
  private string framework(string base) {
    base = "net/http" and result = "net/http"
    or
    base = "github.com/gin-gonic/gin" and result = "gin"
    or
    base = "github.com/go-chi/chi" and result = "chi"
    or
    base = "github.com/labstack/echo" and result = "echo"
    or
    base = "github.com/gorilla/mux" and result = "gorilla/mux"
    or
    base = "github.com/julienschmidt/httprouter" and result = "httprouter"
    or
    base = "github.com/gofiber/fiber" and result = "fiber"
    or
    base =
      [
        "github.com/beego/beego/server/web", "github.com/beego/beego/server/web/context",
        "github.com/astaxie/beego", "github.com/astaxie/beego/context"
      ] and
    result = "beego"
  }

  /** Holds if `path` is a package of framework `fw`. */
  private predicate fwPackage(string path, string fw) {
    exists(string base | fw = framework(base) | path = package(base, ""))
  }

  /**
   * Holds if `f` is the function `name` of framework `fw` when `type` is "", or its method `name`
   * on the type named `type`.
   */
  private predicate fwFunction(Function f, string fw, string type, string name) {
    f.getName() = name and
    fwPackage(f.getPackage().getPath(), fw) and
    (
      f.(Method).getReceiverBaseType().getName() = type
      or
      not f instanceof Method and type = ""
    )
  }

  /**
   * Gets the name of the API `type.name` of the package of `f`, as matched (a call can have two
   * targets, `Request.FormValue` and the same method promoted into another type).
   */
  bindingset[type, name]
  private string apiName(Function f, string type, string name) {
    if type = ""
    then result = f.getPackage().getPath() + "." + name
    else result = f.getPackage().getPath() + "." + type + "." + name
  }

  /** Holds if `c` calls method `name` declared on one of the types `types` of framework `fw`. */
  private predicate fwCall(DataFlow::MethodCallNode c, string fw, string name) {
    exists(string type | fwFunction(c.getTarget(), fw, type, name) |
      fw = "net/http" and type = "ServeMux"
      or
      fw = "gin" and type = ["Engine", "RouterGroup", "IRoutes", "IRouter"]
      or
      fw = "chi" and type = ["Mux", "Router"]
      or
      fw = "echo" and type = ["Echo", "Group"]
      or
      fw = "gorilla/mux" and type = ["Router", "Route"]
      or
      fw = "httprouter" and type = "Router"
      or
      fw = "fiber" and type = ["App", "Group", "Router", "Route"]
    )
  }

  /** Holds if `c` calls the package-level function `name` of framework `fw`. */
  private predicate fwFuncCall(DataFlow::CallNode c, string fw, string name) {
    fwFunction(c.getTarget(), fw, "", name)
  }

  /** Holds if `n` creates a router that no other router contains. */
  private predicate rootRouter(DataFlow::CallNode n) {
    fwFuncCall(n, "gin", ["New", "Default"]) or
    fwFuncCall(n, "chi", ["NewRouter", "NewMux"]) or
    fwFuncCall(n, "echo", "New") or
    fwFuncCall(n, "gorilla/mux", "NewRouter") or
    fwFuncCall(n, "httprouter", "New") or
    fwFuncCall(n, "fiber", "New") or
    fwFuncCall(n, "net/http", "NewServeMux")
  }

  /** Gets the function `c` calls, as a data-flow node: a declared function or a literal. */
  private DataFlow::FunctionNode calleeNode(DataFlow::CallNode c) {
    result.getFunction() = c.getTarget()
    or
    result.(DataFlow::FuncLitNode).getExpr() = c.getACallee()
  }

  /** Holds if the value of `src` reaches `n` locally or as what a function returns. */
  private predicate reaches(DataFlow::Node src, DataFlow::Node n) {
    src.getASuccessor*() = n
    or
    exists(DataFlow::CallNode c |
      c.getASuccessor*() = n and
      src.getASuccessor*() = calleeNode(c).getAResult()
    )
  }

  /** Holds if `call` is a net/http `Handle`/`HandleFunc` registration. */
  private predicate netHttpRegistration(DataFlow::CallNode call) {
    fwFuncCall(call, "net/http", ["Handle", "HandleFunc"]) or
    fwCall(call, "net/http", ["Handle", "HandleFunc"])
  }

  /** Holds if the router created at `root` is mounted under `prefix` on the router `parent`. */
  private predicate mounted(DataFlow::Node root, DataFlow::Node parent, string prefix) {
    rootRouter(root) and
    (
      exists(DataFlow::MethodCallNode m |
        (fwCall(m, "chi", "Mount") or fwCall(m, "fiber", "Mount")) and
        reaches(root, m.getArgument(1)) and
        parent = m.getReceiver() and
        prefix = pathText(m.getArgument(0))
      )
      or
      // mux.Handle("/api/", http.StripPrefix("/api", sub)): sub sees the path without "/api".
      exists(DataFlow::MethodCallNode reg, DataFlow::CallNode strip |
        netHttpRegistration(reg) and
        fwFuncCall(strip, "net/http", "StripPrefix") and
        strip.getASuccessor*() = reg.getArgument(1) and
        reaches(root, strip.getArgument(1)) and
        parent = reg.getReceiver() and
        prefix = pathText(strip.getArgument(0))
      )
    )
  }

  /** Gets `a` and `b` joined as a router joins a group prefix and a route path. */
  bindingset[a, b]
  string joinPath(string a, string b) {
    if b = ""
    then result = a
    else
      if a = ""
      then result = b
      else
        if a.matches("%/") and b.matches("/%")
        then result = a + b.suffix(1)
        else
          if a.matches("%/") or b.matches("/%")
          then result = a + b
          else result = a + "/" + b
  }

  /**
   * Gets a gorilla/mux call whose result flows to `n`, or one further up a chain of route
   * builder calls (`r.Path("/x").Methods("GET")`), without crossing into a parent router.
   */
  private DataFlow::MethodCallNode muxChain(DataFlow::Node n) {
    result = n.getAPredecessor*() and fwCall(result, "gorilla/mux", _)
    or
    exists(DataFlow::MethodCallNode c | c = muxChain(n) and not c.getTarget().getName() = "Subrouter" |
      result = muxChain(c.getReceiver())
    )
  }

  /** Gets a path prefix that routes registered on the router `router` are served under. */
  string prefixOf(DataFlow::Node router) {
    result = prefixAt(router.getAPredecessor*()) and result.length() < 400
  }

  private string prefixAt(DataFlow::Node src) {
    rootRouter(src) and not mounted(src, _, _) and result = ""
    or
    exists(DataFlow::Node parent, string p | mounted(src, parent, p) |
      result = joinPath(prefixOf(parent), p)
    )
    or
    exists(DataFlow::MethodCallNode g | g = src |
      (fwCall(g, "gin", "Group") or fwCall(g, "echo", "Group") or fwCall(g, "fiber", "Group")) and
      result = joinPath(prefixOf(g.getReceiver()), pathText(g.getArgument(0)))
      or
      fwCall(g, "gorilla/mux", "Subrouter") and
      exists(DataFlow::MethodCallNode pp | pp = muxChain(g.getReceiver()) |
        fwCall(pp, "gorilla/mux", "PathPrefix") and
        result = joinPath(prefixOf(pp.getReceiver()), pathText(pp.getArgument(0)))
      )
      or
      fwCall(g, "gorilla/mux", "Subrouter") and
      not fwCall(muxChain(g.getReceiver()), "gorilla/mux", "PathPrefix") and
      exists(DataFlow::MethodCallNode base |
        base = muxChain(g.getReceiver()) and
        base.getTarget().(Method).getReceiverBaseType().getName() = "Router"
      |
        result = prefixOf(base.getReceiver())
      )
      or
      fwCall(g, "chi", "With") and result = prefixOf(g.getReceiver())
    )
    or
    // The parameter of a function that a framework calls with a sub-router.
    exists(DataFlow::MethodCallNode rc, DataFlow::FunctionNode f | src = f.getParameter(0) |
      fwCall(rc, "chi", "Route") and
      f = rc.getCallback(1) and
      result = joinPath(prefixOf(rc.getReceiver()), pathText(rc.getArgument(0)))
      or
      fwCall(rc, "chi", "Group") and f = rc.getCallback(0) and result = prefixOf(rc.getReceiver())
      or
      fwCall(rc, "fiber", "Route") and
      f = rc.getCallback(1) and
      result = joinPath(prefixOf(rc.getReceiver()), pathText(rc.getArgument(0)))
    )
    or
    // A parameter of a function: the routers its callers pass.
    exists(Parameter p, FuncDef fd, int i, DataFlow::CallNode c |
      src = DataFlow::parameterNode(p) and p.isParameterOf(fd, i) and c.getACallee() = fd
    |
      result = prefixOf(c.getArgument(i))
    )
    or
    // A struct field or package variable: the routers written to it.
    exists(Variable v, Write w, DataFlow::Node rhs |
      src.(DataFlow::ReadNode).reads(v) and
      not v instanceof LocalVariable and
      (w.writes(v, rhs) or w.writesField(_, v, rhs))
    |
      result = prefixOf(rhs)
    )
  }

  /**
   * Gets the text of the route path or prefix expression `n`: its value when it is a constant,
   * else its constant parts with every other part written `<expr>`
   * (`rt.Base + "/{sink}"` gives `<rt.Base>/{sink}`).
   */
  string pathText(DataFlow::Node n) { result = exprText(n.asExpr()) }

  private string exprText(Expr e) {
    result = e.getStringValue()
    or
    not exists(e.getStringValue()) and
    (
      result = exprText(e.(AddExpr).getLeftOperand()) + exprText(e.(AddExpr).getRightOperand())
      or
      e instanceof ParenExpr and result = exprText(e.(ParenExpr).getExpr())
      or
      not e instanceof AddExpr and not e instanceof ParenExpr and result = "<" + exprName(e) + ">"
    )
  }

  private string exprName(Expr e) {
    result = e.(Ident).getName()
    or
    result = exprName(e.(SelectorExpr).getBase()) + "." + e.(SelectorExpr).getSelector().getName()
    or
    not e instanceof Ident and not e instanceof SelectorExpr and result = "?"
  }

  /**
   * Holds if the `net/http` (or chi) pattern `pattern` names `method` (or "ANY"), `host` (or "")
   * and `path`.
   */
  bindingset[pattern]
  private predicate splitPattern(string pattern, string method, string host, string path) {
    exists(string rest |
      if pattern.regexpMatch("[A-Z]+[ \\t]+.*")
      then (
        method = pattern.regexpCapture("([A-Z]+)[ \\t]+.*", 1) and
        rest = pattern.regexpCapture("[A-Z]+[ \\t]+(.*)", 1)
      ) else (
        method = "ANY" and rest = pattern
      )
    |
      if rest.matches("/%") or rest.matches("<%")
      then (
        host = "" and path = rest
      ) else (
        host = rest.regexpCapture("([^/]*)(/.*)", 1) and
        path = rest.regexpCapture("([^/]*)(/.*)", 2)
      )
    )
  }

  /** Gets the string values of the elements of the slice literal `n` (`[]string{"GET", "POST"}`). */
  private string sliceStrings(DataFlow::Node n) {
    result = n.asExpr().(CompositeLit).getAnElement().getStringValue()
  }

  /** Gets an HTTP method a gorilla/mux route `reg` (a handler registration) is restricted to. */
  private string muxMethod(DataFlow::CallNode reg) {
    exists(DataFlow::MethodCallNode m |
      fwCall(m, "gorilla/mux", "Methods") and
      (
        m = muxChain(reg.(DataFlow::MethodCallNode).getReceiver())
        or
        m.getReceiver().getAPredecessor*() = reg
      )
    |
      result = m.getASyntacticArgument().getStringValue()
    )
  }

  /**
   * Holds if `reg` registers the handler argument `handler` for `method` (upper case, or "ANY") at
   * the route `path` as written in `reg` (before any group prefix), for requests to `host` (""
   * for any), in framework `fw`. `role` is "handler" for the function that serves the route and
   * "middleware" for one that runs before it.
   */
  predicate route(
    DataFlow::CallNode reg, string fw, string method, string host, string path,
    DataFlow::Node handler, string role
  ) {
    fw = "net/http" and
    netHttpRegistration(reg) and
    splitPattern(pathText(reg.getArgument(0)), method, host, path) and
    handler = reg.getArgument(1) and
    // A sub-mux handed the requests under a prefix serves its own routes; it is not a handler.
    (
      if
        exists(DataFlow::CallNode strip |
          fwFuncCall(strip, "net/http", "StripPrefix") and strip.getASuccessor*() = handler
        )
        or
        lookThroughPointerType(handler.getType()).hasQualifiedName("net/http", "ServeMux")
      then role = "mount"
      else role = "handler"
    )
    or
    exists(string name, int pathArg, int i |
      fw = "gin" and
      fwCall(reg, "gin", name) and
      (
        name = ["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"] and
        method = name and
        pathArg = 0
        or
        name = "Any" and method = "ANY" and pathArg = 0
        or
        name = "Handle" and method = reg.getArgument(0).getStringValue() and pathArg = 1
        or
        name = "Match" and method = sliceStrings(reg.getArgument(0)) and pathArg = 1
      )
      or
      fw = "fiber" and
      fwCall(reg, "fiber", name) and
      (
        name = ["Get", "Post", "Put", "Delete", "Patch", "Head", "Options", "Connect", "Trace"] and
        method = name.toUpperCase() and
        pathArg = 0
        or
        name = "All" and method = "ANY" and pathArg = 0
        or
        name = "Add" and method = reg.getArgument(0).getStringValue() and pathArg = 1
      )
    |
      host = "" and
      path = pathText(reg.getArgument(pathArg)) and
      handler = reg.getSyntacticArgument(i) and
      i > pathArg and
      if i = max(int j | exists(reg.getSyntacticArgument(j)))
      then role = "handler"
      else role = "middleware"
    )
    or
    exists(string name, int pathArg, int i |
      fw = "echo" and
      fwCall(reg, "echo", name) and
      (
        name = ["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "CONNECT", "TRACE"] and
        method = name and
        pathArg = 0
        or
        name = "Any" and method = "ANY" and pathArg = 0
        or
        name = "Add" and method = reg.getArgument(0).getStringValue() and pathArg = 1
        or
        name = "Match" and method = sliceStrings(reg.getArgument(0)) and pathArg = 1
      )
    |
      host = "" and
      path = pathText(reg.getArgument(pathArg)) and
      handler = reg.getSyntacticArgument(i) and
      i > pathArg and
      if i = pathArg + 1 then role = "handler" else role = "middleware"
    )
    or
    exists(string name |
      fw = "chi" and
      fwCall(reg, "chi", name) and
      role = "handler"
    |
      name = ["Get", "Post", "Put", "Delete", "Patch", "Head", "Options", "Connect", "Trace"] and
      method = name.toUpperCase() and
      host = "" and
      path = pathText(reg.getArgument(0)) and
      handler = reg.getArgument(1)
      or
      name = ["Handle", "HandleFunc"] and
      splitPattern(pathText(reg.getArgument(0)), method, host, path) and
      handler = reg.getArgument(1)
      or
      name = ["Method", "MethodFunc"] and
      method = reg.getArgument(0).getStringValue().toUpperCase() and
      host = "" and
      path = pathText(reg.getArgument(1)) and
      handler = reg.getArgument(2)
    )
    or
    fw = "gorilla/mux" and
    host = "" and
    role = "handler" and
    (
      fwCall(reg, "gorilla/mux", ["HandleFunc", "Handle"]) and
      reg.getTarget().(Method).getReceiverBaseType().getName() = "Router" and
      path = pathText(reg.getArgument(0)) and
      handler = reg.getArgument(1)
      or
      fwCall(reg, "gorilla/mux", ["HandlerFunc", "Handler"]) and
      reg.getTarget().(Method).getReceiverBaseType().getName() = "Route" and
      exists(DataFlow::MethodCallNode p |
        p = muxChain(reg.(DataFlow::MethodCallNode).getReceiver()) and
        fwCall(p, "gorilla/mux", ["Path", "PathPrefix"])
      |
        path = pathText(p.getArgument(0))
      ) and
      handler = reg.getArgument(0)
    ) and
    (
      method = muxMethod(reg)
      or
      not exists(muxMethod(reg)) and method = "ANY"
    )
    or
    exists(string name |
      fw = "httprouter" and
      fwCall(reg, "httprouter", name) and
      host = "" and
      role = "handler"
    |
      name = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"] and
      method = name and
      path = pathText(reg.getArgument(0)) and
      handler = reg.getArgument(1)
      or
      name = ["Handle", "Handler", "HandlerFunc"] and
      method = reg.getArgument(0).getStringValue() and
      path = pathText(reg.getArgument(1)) and
      handler = reg.getArgument(2)
    )
  }

  /** Gets the router the registration `reg` adds its route to, if it has one. */
  DataFlow::Node routerOf(DataFlow::CallNode reg) {
    route(reg, _, _, _, _, _, _) and
    if reg.getTarget().(Method).getReceiverBaseType().getName() = "Route"
    then
      exists(DataFlow::MethodCallNode base |
        base = muxChain(reg.(DataFlow::MethodCallNode).getReceiver()) and
        base.getTarget().(Method).getReceiverBaseType().getName() = "Router" and
        result = base.getReceiver()
      )
    else result = reg.(DataFlow::MethodCallNode).getReceiver()
  }

  /**
   * Gets the full path a registration serves: the path as written behind every group, `Route`
   * and mount prefix. `resolved` is "false" when the router's prefix could not be recovered and
   * the path is given as written.
   */
  string fullPath(DataFlow::CallNode reg, string written, string resolved) {
    route(reg, _, _, _, written, _, _) and
    (
      not exists(routerOf(reg)) and result = written and resolved = "true"
      or
      result = joinPath(prefixOf(routerOf(reg)), written) and resolved = "true"
      or
      exists(routerOf(reg)) and
      not exists(prefixOf(routerOf(reg))) and
      result = written and
      resolved = "false"
    )
  }

  /**
   * Gets a function that serves requests when the handler expression `arg` is registered:
   * a function or method value, a function literal, the function a handler factory returns, a
   * handler wrapped by middleware, or the `ServeHTTP` method of a handler type.
   */
  FuncDef handlerFunc(DataFlow::Node arg) {
    exists(DataFlow::FunctionNode f | f.getASuccessor*() = arg |
      result = f.(DataFlow::FuncLitNode).getExpr()
      or
      result = f.getFunction().getFuncDecl()
    )
    or
    exists(DataFlow::ReadNode rn, Method m | rn.getASuccessor*() = arg and rn.readsMethod(_, m) |
      result = m.getFuncDecl()
    )
    or
    // A reference to a declared function: `mux.HandleFunc("/x", stdFiles)`.
    exists(DataFlow::ReadNode rn, Function f | rn.getASuccessor*() = arg and rn.reads(f) |
      result = f.getFuncDecl()
    )
    or
    exists(DataFlow::TypeCastNode tc | tc.getASuccessor*() = arg |
      result = handlerFunc(DataFlow::exprNode(tc.getExpr().(ConversionExpr).getOperand()))
    )
    or
    exists(DataFlow::CallNode c | c.getASuccessor*() = arg |
      // A handler factory, or a closure called on the spot: `func(s) func(c) {...}(s)`.
      result = handlerFunc(calleeNode(c).getAResult())
      or
      result = handlerFunc(c.getASyntacticArgument())
    )
    or
    exists(Method m |
      m = [arg.getType(), lookThroughPointerType(arg.getType())].getMethod("ServeHTTP") and
      result = m.getFuncDecl()
    )
  }

  /** Gets a function that serves some route (or runs as its middleware). */
  FuncDef aHandler() {
    exists(DataFlow::Node arg | route(_, _, _, _, _, arg, ["handler", "middleware"]) |
      result = handlerFunc(arg)
    )
  }

  /** Holds if running `caller` may run `callee`: it calls it, or contains it as a literal. */
  private predicate runs(FuncDef caller, FuncDef callee) {
    exists(DataFlow::CallNode c | c.getRoot() = caller and c.getACallee() = callee)
    or
    callee.(FuncLit).getEnclosingFunction() = caller
  }

  /**
   * Gets a route handler from which the code of `f` may run: `f` itself, a function literal it
   * is nested in, or a handler that calls it through any chain of calls (`logErr(c, ...)`).
   */
  FuncDef handlerReaching(FuncDef f) { result = aHandler() and runs*(result, f) }

  /** Gets a readable name of the function `f`. */
  string funcName(FuncDef f) {
    exists(Function fn | fn = f.(FuncDecl).getFunction() |
      if fn instanceof Method
      then result = fn.(Method).getReceiverBaseType().getName() + "." + fn.getName()
      else result = fn.getName()
    )
    or
    f instanceof FuncLit and result = "func literal"
  }

  /** Gets the innermost function that contains `n`. */
  FuncDef enclosingFunction(DataFlow::Node n) {
    result = n.getRoot()
    or
    not exists(n.getRoot()) and
    result = n.(DataFlow::PostUpdateNode).getPreUpdateNode().getRoot()
  }

  /* ---------------------------------------------------------------------------------------- */
  /* Sources and the request input they read                                                  */
  /* ---------------------------------------------------------------------------------------- */
  /** Holds if `n` is a source of untrusted data of threat model `model`. */
  predicate source(DataFlow::Node n, string model) {
    model = n.(SourceNode).getThreatModel()
    or
    ExternalFlow::sourceNode(n, model)
  }

  /**
   * Gets a string constant `n` may hold: its own value, or for a parameter of a helper
   * function (`queryParam(r, "path")`), the constants its callers pass.
   */
  string nameOf(DataFlow::Node n) {
    result = n.getStringValue()
    or
    not exists(n.getStringValue()) and
    exists(Parameter p, FuncDef fd, int i, DataFlow::CallNode c |
      n.getAPredecessor*() = DataFlow::parameterNode(p) and
      p.isParameterOf(fd, i) and
      c.getACallee() = fd
    |
      result = nameOf(c.getArgument(i))
    )
  }

  /**
   * Holds if calling `type.meth` of framework `fw` (the function `meth` when `type` is "")
   * reads request input of `kind`, named by its string argument `nameArg`, or by `fixed` when
   * `nameArg` is -1. `pref` orders the places one accessor reads, most convenient first.
   */
  private predicate accessor(
    string fw, string type, string meth, string kind, int nameArg, string fixed, int pref
  ) {
    fw = "net/http" and
    type = "Request" and
    (
      meth = "FormValue" and kind = "query" and nameArg = 0 and fixed = "" and pref = 0
      or
      meth = "FormValue" and kind = "form" and nameArg = 0 and fixed = "" and pref = 1
      or
      meth = "PostFormValue" and kind = "form" and nameArg = 0 and fixed = "" and pref = 0
      or
      meth = "Cookie" and kind = "cookie" and nameArg = 0 and fixed = "" and pref = 0
      or
      meth = "FormFile" and kind = "multipart" and nameArg = 0 and fixed = "" and pref = 0
      or
      meth = "PathValue" and kind = "path" and nameArg = 0 and fixed = "" and pref = 0
      or
      meth = "Referer" and kind = "header" and nameArg = -1 and fixed = "Referer" and pref = 0
      or
      meth = "UserAgent" and kind = "header" and nameArg = -1 and fixed = "User-Agent" and pref = 0
      or
      meth = "Cookies" and kind = "cookie" and nameArg = -1 and fixed = "" and pref = 0
      or
      meth = "MultipartReader" and kind = "multipart" and nameArg = -1 and fixed = "" and pref = 0
    )
    or
    fw = "gin" and
    type = "Context" and
    fixed = "" and
    pref = 0 and
    (
      meth =
        [
          "Query", "DefaultQuery", "GetQuery", "QueryArray", "GetQueryArray", "QueryMap",
          "GetQueryMap"
        ] and
      kind = "query" and
      nameArg = 0
      or
      meth = "Param" and kind = "path" and nameArg = 0
      or
      meth =
        [
          "PostForm", "DefaultPostForm", "GetPostForm", "PostFormArray", "GetPostFormArray",
          "PostFormMap", "GetPostFormMap"
        ] and
      kind = "form" and
      nameArg = 0
      or
      meth = "GetHeader" and kind = "header" and nameArg = 0
      or
      meth = "Cookie" and kind = "cookie" and nameArg = 0
      or
      meth = "GetRawData" and kind = "body" and nameArg = -1
      or
      meth = "FullPath" and kind = "route" and nameArg = -1
      or
      // Values a middleware stored with c.Set: not read from the request.
      meth =
        ["GetString", "GetStringMap", "GetStringMapString", "GetStringMapStringSlice", "GetStringSlice"] and
      kind = "context" and
      nameArg = 0
    )
    or
    fw = "gin" and
    type = "Context" and
    nameArg = -1 and
    pref = 0 and
    kind = "header" and
    (
      meth = "ClientIP" and fixed = "X-Forwarded-For"
      or
      meth = "ContentType" and fixed = "Content-Type"
    )
    or
    fw = "chi" and
    fixed = "" and
    pref = 0 and
    kind = "path" and
    (
      type = "" and meth = ["URLParam", "URLParamFromCtx"] and nameArg = 1
      or
      type = "Context" and meth = "URLParam" and nameArg = 0
    )
    or
    fw = "gorilla/mux" and
    type = "" and
    meth = "Vars" and
    kind = "path" and
    nameArg = -1 and
    fixed = "" and
    pref = 0
    or
    fw = "echo" and
    type = "Context" and
    fixed = "" and
    (
      meth = "Param" and kind = "path" and nameArg = 0 and pref = 0
      or
      meth = "ParamValues" and kind = "path" and nameArg = -1 and pref = 0
      or
      meth = "QueryParam" and kind = "query" and nameArg = 0 and pref = 0
      or
      meth = ["QueryParams", "QueryString"] and kind = "query" and nameArg = -1 and pref = 0
      or
      meth = "FormValue" and kind = "query" and nameArg = 0 and pref = 0
      or
      meth = "FormValue" and kind = "form" and nameArg = 0 and pref = 1
      or
      meth = "FormParams" and kind = "form" and nameArg = -1 and pref = 0
      or
      meth = "FormFile" and kind = "multipart" and nameArg = 0 and pref = 0
      or
      meth = "MultipartForm" and kind = "multipart" and nameArg = -1 and pref = 0
      or
      meth = "Cookie" and kind = "cookie" and nameArg = 0 and pref = 0
      or
      meth = "Cookies" and kind = "cookie" and nameArg = -1 and pref = 0
    )
    or
    fw = "fiber" and
    type = "Ctx" and
    fixed = "" and
    (
      meth = "Query" and kind = "query" and nameArg = 0 and pref = 0
      or
      meth = "Params" and kind = "path" and nameArg = 0 and pref = 0
      or
      meth = "FormValue" and kind = "form" and nameArg = 0 and pref = 0
      or
      meth = "Get" and kind = "header" and nameArg = 0 and pref = 0
      or
      meth = "Cookies" and kind = "cookie" and nameArg = 0 and pref = 0
      or
      meth = ["Body", "BodyRaw"] and kind = "body" and nameArg = -1 and pref = 0
      or
      meth = "OriginalURL" and kind = "url" and nameArg = -1 and pref = 0
    )
    or
    fw = "httprouter" and
    fixed = "" and
    pref = 0 and
    kind = "path" and
    (
      type = "Params" and meth = "ByName" and nameArg = 0
      or
      type = "" and meth = "ParamsFromContext" and nameArg = -1
    )
    or
    fw = "beego" and
    fixed = "" and
    (
      type = "Controller" and meth = ["GetString", "GetStrings"] and kind = "query" and nameArg = 0 and pref = 0
      or
      type = "Controller" and meth = ["GetString", "GetStrings"] and kind = "form" and nameArg = 0 and pref = 1
      or
      type = "Controller" and meth = ["GetFile", "GetFiles"] and kind = "multipart" and nameArg = 0 and pref = 0
      or
      type = "BeegoInput" and meth = "Param" and kind = "path" and nameArg = 0 and pref = 0
      or
      type = "BeegoInput" and meth = "Query" and kind = "query" and nameArg = 0 and pref = 0
      or
      type = "BeegoInput" and meth = "Query" and kind = "form" and nameArg = 0 and pref = 1
      or
      type = "BeegoInput" and meth = "Header" and kind = "header" and nameArg = 0 and pref = 0
      or
      type = ["BeegoInput", "Context"] and meth = ["Cookie", "GetCookie"] and kind = "cookie" and nameArg = 0 and pref = 0
    )
  }

  /**
   * Holds if `type.meth` of framework `fw` binds request input of `kind` into the value its
   * argument `arg` points to, by the struct tag `tagKey`.
   */
  private predicate binder(string fw, string type, string meth, int arg, string kind, string tagKey, int pref) {
    fw = "gin" and
    type = "Context" and
    arg = 0 and
    (
      meth = ["Bind", "ShouldBind", "ShouldBindWith", "MustBindWith", "BindWith"] and
      (
        kind = "json" and tagKey = "json" and pref = 0
        or
        kind = "form" and tagKey = "form" and pref = 1
        or
        kind = "query" and tagKey = "form" and pref = 2
      )
      or
      meth = ["BindJSON", "ShouldBindJSON", "ShouldBindBodyWith"] and
      kind = "json" and
      tagKey = "json" and
      pref = 0
      or
      meth = ["BindQuery", "ShouldBindQuery"] and kind = "query" and tagKey = "form" and pref = 0
      or
      meth = ["BindUri", "ShouldBindUri"] and kind = "path" and tagKey = "uri" and pref = 0
      or
      meth = ["BindHeader", "ShouldBindHeader"] and kind = "header" and tagKey = "header" and pref = 0
      or
      meth = ["BindXML", "ShouldBindXML"] and kind = "xml" and tagKey = "xml" and pref = 0
      or
      meth = ["BindYAML", "ShouldBindYAML"] and kind = "yaml" and tagKey = "yaml" and pref = 0
    )
    or
    fw = "echo" and
    type = "Context" and
    meth = "Bind" and
    arg = 0 and
    (
      kind = "json" and tagKey = "json" and pref = 0
      or
      kind = "form" and tagKey = "form" and pref = 1
      or
      kind = "query" and tagKey = "query" and pref = 2
      or
      kind = "path" and tagKey = "param" and pref = 3
    )
    or
    fw = "fiber" and
    type = "Ctx" and
    arg = 0 and
    (
      meth = "BodyParser" and
      (
        kind = "json" and tagKey = "json" and pref = 0
        or
        kind = "form" and tagKey = "form" and pref = 1
      )
      or
      meth = "QueryParser" and kind = "query" and tagKey = "query" and pref = 0
      or
      meth = "ParamsParser" and kind = "path" and tagKey = "params" and pref = 0
      or
      meth = "ReqHeaderParser" and kind = "header" and tagKey = "reqHeader" and pref = 0
    )
    or
    fw = "beego" and
    type = "Controller" and
    meth = "ParseForm" and
    arg = 0 and
    kind = "form" and
    tagKey = "form" and
    pref = 0
  }

  /**
   * Holds if the source `src` is a field of a request object holding input of `kind` that is
   * read by key (`r.Header`, `r.Form`), or as a whole (`r.Body`, `r.URL`).
   */
  private predicate fieldSource(DataFlow::Node src, string kind, string api, int pref) {
    exists(string field |
      src.(DataFlow::ReadNode).readsField(_, "net/http", "Request", field) and
      api = "net/http.Request." + field
    |
      field = ["Body", "GetBody"] and kind = "body" and pref = 0
      or
      field = "Form" and kind = "query" and pref = 0
      or
      field = "Form" and kind = "form" and pref = 1
      or
      field = "PostForm" and kind = "form" and pref = 0
      or
      field = "MultipartForm" and kind = "multipart" and pref = 0
      or
      field = ["Header", "Trailer"] and kind = "header" and pref = 0
      or
      field = "URL" and kind = "url" and pref = 0
    )
    or
    exists(string pkg |
      fwPackage(pkg, "gin") and
      src.(DataFlow::ReadNode).readsField(_, pkg, "Context", "Params") and
      kind = "path" and
      pref = 0 and
      api = "github.com/gin-gonic/gin.Context.Params"
    )
    or
    exists(string pkg |
      fwPackage(pkg, "beego") and
      src.(DataFlow::ReadNode).readsField(_, pkg, "BeegoInput", "RequestBody") and
      kind = "body" and
      pref = 0 and
      api = "beego.BeegoInput.RequestBody"
    )
  }

  /** Holds if `src` is the value of a call of an accessor that returns a whole map of inputs. */
  private predicate mapSource(DataFlow::Node src, string kind, int pref) {
    exists(DataFlow::CallNode c | src = c.getAResult() or src = c |
      fwFuncCall(c, "gorilla/mux", "Vars") and kind = "path" and pref = 0
      or
      fwFunction(c.getTarget(), "echo", "Context", "QueryParams") and kind = "query" and pref = 0
      or
      fwFunction(c.getTarget(), "echo", "Context", "FormParams") and kind = "form" and pref = 0
      or
      fwFuncCall(c, "httprouter", "ParamsFromContext") and kind = "path" and pref = 0
    )
    or
    fieldSource(src, kind, _, pref) and kind = ["query", "form", "header", "path"]
  }

  /** Holds if `read` looks up the key `name` in the input map or container `container`. */
  private predicate keyedRead(DataFlow::Node container, DataFlow::Node read, string name, string api) {
    exists(DataFlow::MethodCallNode g, Method m | read = g and m = g.getTarget() |
      (
        m.hasQualifiedName("net/url", "Values", "Get") or
        m.hasQualifiedName("net/http", "Header", ["Get", "Values"]) or
        fwFunction(m, "gin", "Params", ["ByName", "Get"]) or
        fwFunction(m, "httprouter", "Params", "ByName")
      ) and
      g.getReceiver().getAPredecessor*() = container and
      name = nameOf(g.getArgument(0)) and
      api = m.getQualifiedName()
    )
    or
    exists(DataFlow::ElementReadNode er, DataFlow::Node base, DataFlow::Node index |
      read = er and er.readsElement(base, index)
    |
      base.getAPredecessor*() = container and
      name = nameOf(index) and
      api = "index"
    )
  }

  /** Holds if `call` binds what `src` brings in into the value its argument `arg` points to. */
  private predicate binding(
    DataFlow::Node src, DataFlow::CallNode call, int arg, string kind, string tagKey, int pref,
    string api
  ) {
    exists(Function f, string fw, string type, string meth |
      f = call.getTarget() and
      binder(fw, type, meth, arg, kind, tagKey, pref) and
      fwFunction(f, fw, type, meth) and
      src.(DataFlow::PostUpdateNode).getPreUpdateNode() = call.getArgument(arg) and
      api = apiName(f, type, meth)
    )
    or
    // json.NewDecoder(r.Body).Decode(&v), json.Unmarshal(body, &v), and the xml forms.
    exists(string pkg, DataFlow::Node data |
      pkg = ["encoding/json", "encoding/xml"] and
      (
        call.getTarget().(Method).hasQualifiedName(pkg, "Decoder", "Decode") and
        exists(DataFlow::CallNode nd |
          nd.getTarget().hasQualifiedName(pkg, "NewDecoder") and
          nd.getASuccessor*() = call.(DataFlow::MethodCallNode).getReceiver() and
          data = nd.getArgument(0)
        ) and
        arg = 0
        or
        call.getTarget().hasQualifiedName(pkg, "Unmarshal") and
        data = call.getArgument(0) and
        arg = 1
      ) and
      TaintTracking::localTaint(src, data) and
      (if pkg = "encoding/json" then (kind = "json" and tagKey = "json") else (kind = "xml" and tagKey = "xml")) and
      pref = 0 and
      api = call.getTarget().getQualifiedName()
    )
  }

  /** Gets the variable that the argument `arg` (`&v`, or a pointer `v`) of a binding call points to. */
  private Variable boundVariable(DataFlow::Node arg) {
    arg.asExpr().(AddressExpr).getOperand().stripParens().(Ident).refersTo(result)
    or
    arg.asExpr().stripParens().(Ident).refersTo(result) and
    result.getType().getUnderlyingType() instanceof PointerType
  }

  /** Gets the name a request gives the field `f` under the struct tag `key`. */
  bindingset[key]
  string wireName(Field f, string key) {
    exists(string value |
      value = f.getTag().regexpCapture("(.*\\s)?" + key + ":\"([^\"]*)\".*", 2).splitAt(",", 0)
    |
      value = "" and result = f.getName()
      or
      value != "" and value != "-" and result = value
    )
    or
    not f.getTag().regexpMatch("(.*\\s)?" + key + ":\"[^\"]*\".*") and result = f.getName()
  }

  /** Gets the dotted wire name of the field chain `sel` read from the bound variable `v`. */
  private string boundField(SelectorExpr sel, Variable v, string tagKey) {
    tagKey = ["json", "form", "uri", "header", "xml", "yaml", "query", "param", "params", "reqHeader"] and
    exists(Field f | sel.refersTo(f) |
      sel.getBase().stripParens().(Ident).refersTo(v) and result = wireName(f, tagKey)
      or
      result = boundField(sel.getBase().stripParens(), v, tagKey) + "." + wireName(f, tagKey)
    )
  }

  /**
   * Holds if `at` reads request input of `kind` named `name` ("" when the read is not keyed),
   * that the source `src` brings in, through the API `api`. `at` is `src` itself or a later read
   * of it that pins the input down (`q.Get("file")`, `vars["id"]`, `req.Command`). `pref`
   * orders alternative places one read takes its value from, most convenient first.
   */
  predicate input(
    DataFlow::Node at, DataFlow::Node src, string kind, string name, string api, int pref
  ) {
    source(src, _) and
    (
      // A call that names the input itself.
      at = src and
      exists(
        DataFlow::CallNode c, Function f, string fw, string type, string meth, int nameArg,
        string fixed
      |
        (src = c.getAResult() or src = c) and
        f = c.getTarget() and
        fwFunction(f, fw, type, meth) and
        accessor(fw, type, meth, kind, nameArg, fixed, pref) and
        api = apiName(f, type, meth)
      |
        nameArg >= 0 and name = nameOf(c.getArgument(nameArg))
        or
        nameArg >= 0 and not exists(nameOf(c.getArgument(nameArg))) and name = ""
        or
        nameArg < 0 and name = fixed
      )
      or
      at = src and fieldSource(src, kind, api, pref) and name = ""
      or
      at = src and binding(src, _, _, kind, _, pref, api) and name = ""
      or
      // A key looked up in a map of inputs: r.Header.Get("X"), mux.Vars(r)["id"].
      exists(string k | mapSource(src, kind, pref) | keyedRead(src, at, name, k) and api = k)
      or
      // The URL: its query, and its path.
      fieldSource(src, "url", _, _) and
      exists(DataFlow::MethodCallNode q |
        q.getTarget().hasQualifiedName("net/url", "URL", "Query") and
        q.getReceiver().getAPredecessor*() = src and
        kind = "query" and
        pref = 0
      |
        at = q and name = "" and api = "net/url.URL.Query"
        or
        keyedRead(q, at, name, api)
      )
      or
      fieldSource(src, "url", _, _) and
      exists(string field |
        at.(DataFlow::ReadNode).readsField(src, "net/url", "URL", field) and
        api = "net/url.URL." + field
      |
        field = ["Path", "RawPath"] and kind = "path" and name = "" and pref = 0
        or
        field = "RawQuery" and kind = "query" and name = "" and pref = 0
      )
      or
      // A field of a struct the request was bound into: req.Command.
      exists(DataFlow::CallNode call, int arg, string tagKey, Variable v, SelectorExpr sel |
        binding(src, call, arg, kind, tagKey, pref, api) and
        v = boundVariable(call.getArgument(arg)) and
        name = boundField(sel, v, tagKey) and
        at = DataFlow::exprNode(sel) and
        // Only the whole chain: `req.Inner.Path`, not also `req.Inner`.
        not sel.getParent().(SelectorExpr).refersTo(any(Field f))
      )
    )
  }

  /** Holds if the source `src` reads input that `input` does not classify. */
  predicate unclassified(DataFlow::Node src, string api) {
    source(src, _) and
    not input(src, src, _, _, _, _) and
    not exists(DataFlow::Node at | input(at, src, _, _, _, _)) and
    (
      exists(DataFlow::CallNode c | src = c.getAResult() or src = c |
        api = c.getTarget().getQualifiedName()
      )
      or
      exists(Field f | src.(DataFlow::ReadNode).readsField(_, f) | api = f.getQualifiedName())
      or
      exists(DataFlow::CallNode c | src.(DataFlow::PostUpdateNode).getPreUpdateNode() = c.getAnArgument() |
        api = c.getTarget().getQualifiedName()
      )
      or
      not exists(DataFlow::CallNode c |
        src = c.getAResult() or src = c or src.(DataFlow::PostUpdateNode).getPreUpdateNode() = c.getAnArgument()
      ) and
      not src.(DataFlow::ReadNode).readsField(_, _) and
      api = ""
    )
  }
}
