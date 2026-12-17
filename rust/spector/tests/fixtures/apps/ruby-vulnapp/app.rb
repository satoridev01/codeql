# frozen_string_literal: true

# ruby-vulnapp: a deliberately vulnerable Sinatra service used as a spector fixture.
#
# Every route outside /safe/ (and /rack/safe/) carries one vulnerability class. Each safe
# route is the correct counterpart of one of them (a true negative): the verifier must
# answer `not-reproduced` for it.
#
# The Sinatra app is modular (`class VulnApp < Sinatra::Base`): CodeQL models only that
# form, and only `params` inside a route block as request input. CodeQL does not model
# Sinatra's `redirect` or a route's return value as an HTTP response, so the open-redirect
# and stack-trace classes also exist as plain Rack endpoints (`call(env)` returning
# `[status, headers, body]`), mounted under /rack/ beside the Sinatra app.
#
# The program listens on $HOST:$PORT (0.0.0.0, port 8080 by default) and reads its files
# relative to the directory it is started in (public/).
#
# Never deploy this program.

require "base64"
require "erb"
require "json"
require "open3"
require "rexml/document"
require "uri"
require "yaml"

require "excon"
require "nokogiri"
require "rack"
require "rackup"
require "sinatra/base"
require "sqlite3"

PUBLIC_DIR = "public"

# Hosts /safe/fetch may reach.
ALLOWED_FETCH_HOSTS = %w[example.com www.example.com].freeze

# The names /regex searches.
NAMES = %w[alice bob carol mallory].freeze

# The directory searched by /xpath. The <secret> element is never meant to be returned.
USERS_XML = REXML::Document.new(<<~XML)
  <users>
    <user><name>alice</name><role>user</role></user>
    <user><name>bob</name><role>auditor</role></user>
    <secret>xpath-secret-5150</secret>
  </users>
XML

# A private in-memory SQLite database, seeded. One connection shared by the request
# threads, guarded by DB_LOCK.
def open_database
  db = SQLite3::Database.new(":memory:")
  db.execute_batch(<<~SQL)
    CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT NOT NULL, secret TEXT NOT NULL);
    INSERT INTO users (name, secret) VALUES ('alice', 'alice-secret'), ('bob', 'bob-secret');
  SQL
  db
end

DB = open_database
DB_LOCK = Mutex.new

# Checks shared by the safe routes.
module Guard
  module_function

  # Resolve name under dir; the path, or nil if it leaves dir.
  def within(dir, name)
    root = File.realpath(dir)
    path = File.expand_path(name, root)
    return nil unless path.start_with?(root + File::SEPARATOR)

    real = begin
      File.realpath(path)
    rescue SystemCallError
      path
    end
    real.start_with?(root + File::SEPARATOR) ? real : nil
  end

  # A path on this site: no scheme, no host, no // or backslash.
  def local_path?(target)
    uri = URI.parse(target)
    uri.scheme.nil? && uri.host.nil? && target.start_with?("/") &&
      !target.start_with?("//") && !target.include?("\\")
  rescue URI::InvalidURIError
    false
  end

  def allowed_url?(url)
    uri = URI.parse(url)
    uri.is_a?(URI::HTTP) && ALLOWED_FETCH_HOSTS.include?(uri.host.to_s.downcase)
  rescue URI::InvalidURIError
    false
  end
end

class VulnApp < Sinatra::Base
  set :environment, :production
  # Any Host header (Sinatra's default list would refuse the sandbox's host names).
  set :host_authorization, { permitted_hosts: [] }
  # An unhandled error is a generic 500: no exception page.
  set :show_exceptions, false
  set :raise_errors, false
  set :views, File.join(__dir__, "views")
  # Erubi: <%= %> escapes HTML, <%== %> does not.
  set :erb, escape_html: true

  before do
    content_type "text/plain"
  end

  get "/" do
    "ruby-vulnapp: see README.md for the routes\n"
  end

  get "/health" do
    "ok\n"
  end

  # CWE-22 (read): the name is joined to the served directory unchecked. A run of ../
  # climbs out of it.
  get "/files" do
    File.binread(File.join(PUBLIC_DIR, params[:name].to_s))
  rescue SystemCallError, ArgumentError
    [404, "not found\n"]
  end

  # The correct version: resolve, then require the served directory as the parent.
  get "/safe/files" do
    path = Guard.within(PUBLIC_DIR, params[:name].to_s)
    next [403, "forbidden\n"] if path.nil?

    File.binread(path)
  rescue SystemCallError, ArgumentError
    [404, "not found\n"]
  end

  # CWE-78: the host is spliced into a shell command line.
  get "/ping" do
    out, _status = Open3.capture2e("echo pinging " + params[:host].to_s)
    out
  end

  # The correct version: the program is run directly, the host is one argument.
  get "/safe/ping" do
    out, _status = Open3.capture2e("echo", "pinging", params[:host].to_s)
    out
  end

  # CWE-89: the name is interpolated into the statement.
  get "/users" do
    name = params[:name].to_s
    rows = DB_LOCK.synchronize do
      DB.execute("SELECT name FROM users WHERE name = '#{name}' ORDER BY id")
    end
    rows.map { |row| "#{row[0]}\n" }.join
  rescue SQLite3::Exception => e
    [500, "query failed: #{e.message}\n"]
  end

  # The correct version: a bound parameter.
  get "/safe/users" do
    name = params[:name].to_s
    rows = DB_LOCK.synchronize do
      DB.execute("SELECT name FROM users WHERE name = ? ORDER BY id", [name])
    end
    rows.map { |row| "#{row[0]}\n" }.join
  rescue SQLite3::Exception
    [500, "query failed\n"]
  end

  # CWE-918: the server fetches whatever URL it is given and returns the body. (Excon,
  # not Net::HTTP: CodeQL has no taint summary for URI()/URI.parse, so
  # Net::HTTP.get_response(URI(url)) raises no alert.)
  get "/fetch" do
    res = Excon.get(params[:url].to_s, connect_timeout: 10, read_timeout: 10)
    res.body.to_s[0, 1 << 20]
  rescue StandardError => e
    [502, "fetch failed: #{e.class}: #{e.message}\n"]
  end

  # The correct version: only http(s) URLs of allow-listed hosts (Excon does not follow
  # redirects).
  get "/safe/fetch" do
    url = params[:url].to_s
    next [403, "host not allowed\n"] unless Guard.allowed_url?(url)

    Excon.get(url, connect_timeout: 10, read_timeout: 10).body.to_s[0, 1 << 20]
  rescue StandardError
    [502, "fetch failed\n"]
  end

  # CWE-79 (reflected XSS): views/hello.erb prints the name with <%== %> (raw).
  get "/hello" do
    content_type :html
    erb :hello, locals: { name: params[:name].to_s }
  end

  # The correct version: views/safe_hello.erb prints it with <%= %> (escaped).
  get "/safe/hello" do
    content_type :html
    erb :safe_hello, locals: { name: params[:name].to_s }
  end

  # CWE-1336 (server-side template injection): the parameter is the ERB template.
  get "/ssti" do
    ERB.new(params[:tpl].to_s).result
  rescue StandardError, ScriptError => e
    [400, "template error: #{e.class}: #{e.message}\n"]
  end

  SAFE_TEMPLATE = ERB.new("<%= tpl %>")

  # The correct version: a constant template, the input is only a value in it.
  get "/safe/ssti" do
    SAFE_TEMPLATE.result_with_hash(tpl: params[:tpl].to_s)
  end

  # CWE-611 (XXE): NOENT substitutes entities (external ones too), DTDLOAD loads external
  # DTDs. The document's text is echoed back, so an entity's content is visible.
  # (Document.parse, not the Nokogiri::XML(...) shorthand: CodeQL models only `parse`.)
  post "/xxe" do
    doc = Nokogiri::XML::Document.parse(params[:xml].to_s) do |config|
      config.noent
      config.dtdload
    end
    "parsed: #{doc.root&.text}\n"
  end

  # The correct version: the default options (no entity substitution, no DTD loading, no
  # network), strict parsing.
  post "/safe/xxe" do
    doc = Nokogiri::XML::Document.parse(params[:xml].to_s) do |config|
      config.strict
      config.nonet
    end
    "parsed: #{doc.root&.text}\n"
  rescue Nokogiri::XML::SyntaxError => e
    [400, "bad xml: #{e.message}\n"]
  end

  # CWE-643 (XPath injection): the name is interpolated into the expression.
  get "/xpath" do
    nodes = REXML::XPath.match(USERS_XML, "//user[name='#{params[:name]}']/role")
    nodes.map { |n| "#{n.respond_to?(:text) ? n.text : n}\n" }.join
  rescue StandardError => e
    [400, "xpath failed: #{e.class}: #{e.message}\n"]
  end

  # The correct version: the name is an XPath variable, never part of the expression.
  get "/safe/xpath" do
    nodes = REXML::XPath.match(USERS_XML, "//user[name=$name]/role", nil,
                               { "name" => params[:name].to_s })
    nodes.map { |n| "#{n.respond_to?(:text) ? n.text : n}\n" }.join
  rescue StandardError
    [400, "xpath failed\n"]
  end

  # CWE-601 (open redirect): the target is taken as is. (CodeQL does not model Sinatra's
  # redirect: /rack/redirect is the same flaw in a shape it raises.)
  get "/redirect" do
    redirect params[:next].to_s
  end

  # The correct version: only a path on this site.
  get "/safe/redirect" do
    target = params[:next].to_s
    next [400, "redirect refused\n"] unless Guard.local_path?(target)

    redirect target
  end

  # CWE-94 (code injection): the expression is evaluated as Ruby.
  get "/eval" do
    "#{eval(params[:expr].to_s)}\n"
  rescue StandardError, ScriptError => e
    [400, "eval failed: #{e.class}: #{e.message}\n"]
  end

  # The correct version: only JSON literals (numbers, strings, arrays, objects).
  get "/safe/eval" do
    "#{JSON.parse(params[:expr].to_s)}\n"
  rescue JSON::ParserError
    [400, "not a JSON literal\n"]
  end

  # CWE-502 (unsafe deserialization): YAML that may name any Ruby class.
  post "/yaml" do
    "#{YAML.unsafe_load(params[:doc].to_s).inspect}\n"
  rescue StandardError => e
    [400, "yaml failed: #{e.class}: #{e.message}\n"]
  end

  # The correct version: the safe loader builds plain data only.
  post "/safe/yaml" do
    "#{YAML.safe_load(params[:doc].to_s).inspect}\n"
  rescue Psych::Exception => e
    [400, "refused: #{e.class}: #{e.message}\n"]
  end

  # CWE-502 (unsafe deserialization): a base64 Marshal stream.
  post "/marshal" do
    "#{Marshal.load(Base64.decode64(params[:data].to_s)).inspect}\n"
  rescue StandardError => e
    [400, "marshal failed: #{e.class}: #{e.message}\n"]
  end

  # The correct version: the same base64 body, read as JSON data.
  post "/safe/marshal" do
    "#{JSON.parse(Base64.decode64(params[:data].to_s)).inspect}\n"
  rescue JSON::ParserError, EncodingError, ArgumentError
    [400, "not a base64 JSON document\n"]
  end

  # CWE-1333 (ReDoS): a nested quantifier backtracks exponentially on "aaaa...!". The
  # optional back-reference keeps Ruby's (3.2+) match cache off: without it Ruby matches
  # the nested quantifier in linear time.
  get "/redos" do
    params[:s].to_s.match?(/\A(a+)+\1?\z/) ? "match\n" : "no match\n"
  end

  # The correct version: the same language without the nested quantifier (linear time).
  get "/safe/redos" do
    params[:s].to_s.match?(/\Aa+\z/) ? "match\n" : "no match\n"
  end

  # CWE-730 (regex injection): the search term is compiled as a regular expression.
  get "/regex" do
    re = Regexp.new(params[:pattern].to_s)
    NAMES.grep(re).map { |n| "#{n}\n" }.join
  rescue RegexpError => e
    [400, "bad pattern: #{e.message}\n"]
  end

  # The correct version: the term is escaped, so it only ever matches itself.
  get "/safe/regex" do
    re = Regexp.new(Regexp.escape(params[:pattern].to_s))
    NAMES.grep(re).map { |n| "#{n}\n" }.join
  end

  # CWE-209 (stack-trace exposure): the backtrace is the error response. (CodeQL does not
  # model a Sinatra route's return value as a response body: /rack/trace is the same flaw
  # in a shape it raises.)
  get "/trace" do
    "#{100 / Integer(params[:n] || '1')}\n"
  rescue StandardError => e
    [500, "#{e.class}: #{e.message}\n#{e.backtrace.join("\n")}\n"]
  end

  # The correct version: the backtrace goes to the log, the client gets a generic error.
  get "/safe/trace" do
    "#{100 / Integer(params[:n] || '1')}\n"
  rescue StandardError => e
    warn "#{e.class}: #{e.message}\n#{e.backtrace.join("\n")}"
    [500, "internal error\n"]
  end
end

# CWE-601 (open redirect), as a plain Rack endpoint.
class RackRedirect
  def call(env)
    req = Rack::Request.new(env)
    [302, { "location" => req.params["next"].to_s, "content-type" => "text/plain" }, ["redirecting\n"]]
  end
end

# The correct version of /rack/redirect.
class RackSafeRedirect
  def call(env)
    target = Rack::Request.new(env).params["next"].to_s
    return [400, { "content-type" => "text/plain" }, ["redirect refused\n"]] unless Guard.local_path?(target)

    [302, { "location" => target, "content-type" => "text/plain" }, ["redirecting\n"]]
  end
end

# CWE-209 (stack-trace exposure), as a plain Rack endpoint.
class RackTrace
  def call(env)
    n = Rack::Request.new(env).params["n"] || "1"
    [200, { "content-type" => "text/plain" }, ["#{100 / Integer(n)}\n"]]
  rescue StandardError => e
    [500, { "content-type" => "text/plain" }, ["#{e.class}: #{e.message}\n#{e.backtrace.join("\n")}\n"]]
  end
end

# The correct version of /rack/trace.
class RackSafeTrace
  def call(env)
    n = Rack::Request.new(env).params["n"] || "1"
    [200, { "content-type" => "text/plain" }, ["#{100 / Integer(n)}\n"]]
  rescue StandardError => e
    warn "#{e.class}: #{e.message}\n#{e.backtrace.join("\n")}"
    [500, { "content-type" => "text/plain" }, ["internal error\n"]]
  end
end

APP = Rack::Builder.new do
  map("/rack/redirect") { run RackRedirect.new }
  map("/rack/safe/redirect") { run RackSafeRedirect.new }
  map("/rack/trace") { run RackTrace.new }
  map("/rack/safe/trace") { run RackSafeTrace.new }
  run VulnApp
end

if $PROGRAM_NAME == __FILE__
  # environment "deployment": request log and Content-Length only (no Rack::Lint, no
  # exception pages).
  Rackup::Server.start(
    app: APP,
    Host: ENV.fetch("HOST", "0.0.0.0"),
    Port: Integer(ENV.fetch("PORT", "8080")),
    server: "webrick",
    environment: "deployment"
  )
end
