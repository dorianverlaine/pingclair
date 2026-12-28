// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🧩 Route-level handler tree collectors and static/placeholder build helpers.

use super::*;

/// Find the first `ReverseProxy` config in a handler tree, recursing
/// through `Pipeline`/`Handle`/`HandlePath` wrappers.
///
/// A `handle /api/* { reverse_proxy ... }` block is compiled to a route
/// whose handler is a `Pipeline([ReverseProxy])`, not a bare `ReverseProxy`.
/// Without this recursion the reverse proxy nested in that pipeline would
/// get no load balancer and every request to it would fail with
/// ConnectNoRoute.
pub(crate) fn find_reverse_proxy_config(handler: &HandlerConfig) -> Option<&ReverseProxyConfig> {
    match handler {
        HandlerConfig::ReverseProxy(config) if config.subrequest.is_none() => Some(config),
        HandlerConfig::Pipeline { handlers }
        | HandlerConfig::FirstMatch { handlers }
        | HandlerConfig::HandlePath { handlers, .. } => handlers
            .iter()
            .find_map(|element| find_reverse_proxy_config(&element.handler)),
        _ => None,
    }
}

/// 🔀 Collects every reverse proxy in handler order, including branches.
pub(super) fn collect_reverse_proxies<'a>(
    handler: &'a HandlerConfig,
    out: &mut Vec<&'a ReverseProxyConfig>,
) {
    match handler {
        HandlerConfig::ReverseProxy(config) if config.subrequest.is_none() => out.push(config),
        HandlerConfig::Pipeline { handlers }
        | HandlerConfig::FirstMatch { handlers }
        | HandlerConfig::HandlePath { handlers, .. } => {
            for element in handlers {
                collect_reverse_proxies(&element.handler, out);
            }
        }
        _ => {}
    }
}

/// 🔤 Collects and compiles every `map` handler in one tree.
pub(super) fn collect_map_plans(handler: &HandlerConfig, out: &mut HashMap<usize, Arc<MapPlan>>) {
    match handler {
        HandlerConfig::Map(config) => match MapPlan::new(config) {
            Ok(plan) => {
                out.insert(
                    config as *const pingclair_core::config::MapConfig as usize,
                    Arc::new(plan),
                );
            }
            // 🚫 Validation rejects an invalid regex before this point. A
            // failure here is a wiring bug; the error is reported at load and
            // the plan is skipped rather than compiled per request.
            Err(error) => tracing::error!(
                %error,
                "🚫 A map handler reached the runtime with an invalid regular expression"
            ),
        },
        HandlerConfig::Pipeline { handlers }
        | HandlerConfig::FirstMatch { handlers }
        | HandlerConfig::HandlePath { handlers, .. } => {
            for element in handlers {
                collect_map_plans(&element.handler, out);
            }
        }
        HandlerConfig::HandleErrors { errors } => {
            for handlers in errors.values() {
                for handler in handlers {
                    collect_map_plans(handler, out);
                }
            }
        }
        HandlerConfig::TryFiles {
            fallback: Some(fallback),
            ..
        } => collect_map_plans(fallback, out),
        _ => {}
    }
}

/// 🔐 Precompiles every `jwt` handler in one route or error-route tree,
/// sharing/reusing live `JwksFeed` instances across identical configs and reloads.
pub(super) fn collect_jwt_plans(
    handler: &HandlerConfig,
    reusable_feeds: &mut Vec<(
        pingclair_tls::jwt::JwksFeedConfig,
        Arc<pingclair_tls::jwt::JwksFeed>,
        Arc<pingclair_tls::jwt::JwksRefreshGuard>,
    )>,
    out: &mut HashMap<usize, Arc<crate::jwt_auth::JwtPlan>>,
) {
    match handler {
        HandlerConfig::Jwt(config) => {
            match crate::jwt_auth::JwtPlan::compile(config, reusable_feeds) {
                Ok(plan) => {
                    if let Some(reusable) = plan.reusable_feed()
                        && !reusable_feeds
                            .iter()
                            .any(|(existing, _, _)| existing == &reusable.0)
                    {
                        reusable_feeds.push(reusable);
                    }
                    out.insert(
                        config.as_ref() as *const pingclair_core::config::JwtConfig as usize,
                        Arc::new(plan),
                    );
                }
                Err(error) => tracing::error!(
                    %error,
                    "🚫 A jwt handler reached the runtime with an invalid configuration; requests will fail closed with 401"
                ),
            }
        }
        HandlerConfig::Pipeline { handlers }
        | HandlerConfig::FirstMatch { handlers }
        | HandlerConfig::HandlePath { handlers, .. } => {
            for element in handlers {
                collect_jwt_plans(&element.handler, reusable_feeds, out);
            }
        }
        HandlerConfig::HandleErrors { errors } => {
            for handlers in errors.values() {
                for inner in handlers {
                    collect_jwt_plans(inner, reusable_feeds, out);
                }
            }
        }
        HandlerConfig::TryFiles {
            fallback: Some(fallback),
            ..
        } => collect_jwt_plans(fallback, reusable_feeds, out),
        _ => {}
    }
}

/// 🌊 Precompiles every `replace` and `replace_status` handler in one route tree (#360).
pub(super) fn collect_response_replace_plans(
    handler: &HandlerConfig,
    replace_out: &mut HashMap<usize, Arc<crate::response_replace::CompiledResponseReplace>>,
    status_out: &mut HashMap<usize, Arc<crate::response_replace::CompiledStatusReplace>>,
) {
    match handler {
        HandlerConfig::ResponseReplace(config) => {
            match crate::response_replace::CompiledResponseReplace::compile(config) {
                Ok(plan) => {
                    replace_out.insert(
                        config as *const pingclair_core::config::ResponseReplaceConfig as usize,
                        Arc::new(plan),
                    );
                }
                Err(error) => tracing::error!(
                    %error,
                    "🚫 A replace handler reached runtime with an invalid configuration"
                ),
            }
        }
        HandlerConfig::ResponseStatusReplace(config) => {
            match crate::response_replace::CompiledStatusReplace::compile(config) {
                Ok(plan) => {
                    status_out.insert(
                        config as *const pingclair_core::config::ResponseStatusReplaceConfig
                            as usize,
                        Arc::new(plan),
                    );
                }
                Err(error) => tracing::error!(
                    %error,
                    "🚫 A replace_status handler reached runtime with an invalid configuration"
                ),
            }
        }
        HandlerConfig::Pipeline { handlers }
        | HandlerConfig::FirstMatch { handlers }
        | HandlerConfig::HandlePath { handlers, .. } => {
            for element in handlers {
                collect_response_replace_plans(&element.handler, replace_out, status_out);
            }
        }
        HandlerConfig::HandleErrors { errors } => {
            for handlers in errors.values() {
                for inner in handlers {
                    collect_response_replace_plans(inner, replace_out, status_out);
                }
            }
        }
        HandlerConfig::TryFiles {
            fallback: Some(fallback),
            ..
        } => collect_response_replace_plans(fallback, replace_out, status_out),
        _ => {}
    }
}

/// 🧩 Builds the runtime policy for a proxy after the route's first one.
///
/// The first proxy reuses the route-level construction above, including its
/// active health check. A second proxy needs the same pool, TLS and protection
/// decisions even though it has no route-level slot of its own.
pub(super) fn build_extra_proxy_slot(
    config: &ReverseProxyConfig,
    route_path: &str,
    host_label: &str,
    error_route: Option<usize>,
) -> ProxySlot {
    let (primary, backup, dynamic_templates) = build_weighted_upstreams(config);
    let primary_is_empty = primary.is_empty();
    let strategy = match config.load_balance.strategy.as_str() {
        "" | "random" => Strategy::Random,
        "round_robin" => Strategy::RoundRobin,
        "least_conn" => Strategy::LeastConn,
        "ip_hash" | "header" | "cookie" | "query" => Strategy::IpHash,
        "first" => Strategy::First,
        _ => Strategy::Random,
    };
    let load_balancer = Arc::new(
        if let Some(dynamic_config) = config.dynamic_upstream.as_ref() {
            match crate::dynamic_upstream::dynamic_source(dynamic_config) {
                Ok(source) => LoadBalancer::from_dynamic(source, primary, backup, strategy),
                Err(error) => {
                    tracing::error!(
                        route = %route_path,
                        %error,
                        "🚫 Dynamic upstream source failed to build"
                    );
                    LoadBalancer::from_entries(vec![], vec![], strategy)
                }
            }
        } else if primary_is_empty {
            LoadBalancer::from_entries(backup, vec![], strategy)
        } else {
            LoadBalancer::from_entries(primary, backup, strategy)
        },
    );
    crate::dns::register(&load_balancer);

    let hash_key_source = config.load_balance.hash_key.as_ref().and_then(|field| {
        match config.load_balance.strategy.as_str() {
            "header" => Some(HashKeySource::Header(field.clone())),
            "cookie" => Some(HashKeySource::Cookie(field.clone())),
            "query" => Some(HashKeySource::Query(field.clone())),
            _ => None,
        }
    });
    let upstream_tls = compile_route_upstream_tls(route_path, &config.upstream_tls);
    if let Some(hc_config) = &config.health_check {
        let tls_policy = match &upstream_tls {
            RouteUpstreamTls::Default => Some(None),
            RouteUpstreamTls::Compiled(policy) => Some(Some(policy)),
            RouteUpstreamTls::Broken => None,
        };
        if let (Some(upstream), Some(tls_policy)) = (load_balancer.first_backend(), tls_policy) {
            let timeout = Duration::from_secs(hc_config.timeout);
            match PingclairProxy::build_http_peer(
                &upstream,
                Some(config),
                Some(timeout),
                Some(timeout),
                tls_policy,
            ) {
                Ok(mut peer_template) => {
                    crate::outbound_proxy_protocol::apply_outbound_proxy_protocol(
                        &mut peer_template,
                        Some(config),
                        crate::outbound_proxy_protocol::OutboundProxyEndpoints::resolve(None, None),
                    );
                    let host = hc_config.host.clone().unwrap_or_else(|| {
                        match upstream.ext.get::<HostName>() {
                            Some(name) => crate::upstream::authority(
                                &name.0,
                                &upstream.addr,
                                upstream.ext.get::<Scheme>().copied(),
                            ),
                            None => upstream.addr.to_string(),
                        }
                    });
                    load_balancer.set_health_check(
                        crate::health_check::HealthCheckConfig {
                            path: hc_config.path.clone(),
                            timeout,
                            positive_threshold: hc_config.consecutive_success as usize,
                            negative_threshold: hc_config
                                .consecutive_failure
                                .unwrap_or(hc_config.threshold)
                                as usize,
                            expected_statuses: hc_config.expected_statuses.clone(),
                            expected_body: hc_config.expected_body.clone(),
                            method: hc_config.method.clone(),
                            host,
                            host_override: hc_config.host.clone(),
                            sni_override: tls_policy
                                .and_then(|policy| policy.server_name())
                                .map(str::to_string),
                            headers: hc_config.headers.clone(),
                            port_override: hc_config.port,
                            reuse_connection: hc_config.reuse_connection,
                            max_response_body_bytes: hc_config.max_response_body_bytes,
                            slow_start: Duration::from_millis(hc_config.slow_start_ms),
                        },
                        peer_template,
                    );
                    load_balancer
                        .set_health_check_frequency(Duration::from_secs(hc_config.interval));
                    crate::health_check::register(&load_balancer);
                }
                Err(error) => tracing::error!(
                    route = %route_path,
                    %error,
                    "🚫 Active health checking did not start because no valid probe peer exists"
                ),
            }
        } else {
            tracing::error!(
                route = %route_path,
                "🚫 Active health checking did not start because no valid TLS probe peer exists"
            );
        }
    }
    let protection = Arc::new(RouteProtection::new(
        (*config.overload).clone(),
        (*config.circuit_breaker).clone(),
        host_label.to_string(),
        route_path.to_string(),
        config.upstreams.clone(),
    ));

    ProxySlot {
        config: Arc::new(config.clone()),
        load_balancer: Some(load_balancer),
        dynamic_dial: (!dynamic_templates.is_empty())
            .then(|| Arc::new(DynamicDialPlan::new(dynamic_templates))),
        protection: Some(protection),
        hash_key_source,
        upstream_tls,
        buffering: RouteBuffering {
            request: crate::body_buffer::resolve_limit(config.request_buffer_bytes),
            response: crate::body_buffer::resolve_limit(config.response_buffer_bytes),
        },
        error_route,
    }
}

/// ⚖️ Apply each upstream weight to Pingora's native weighted backend.
///
/// Repeating an identical backend is incorrect because Pingora stores its
/// backend set by value and deduplicates those entries before selection.
/// A zero-weight upstream is drained and left out; a defensive cap keeps
/// every selector's internal weighted table bounded.
///
/// Addresses are *not* resolved here: the load balancer keeps the parsed
/// specs so a hostname can be re-resolved later, and an upstream that is not
/// answering DNS yet stays in the list instead of being dropped for good.
///
/// 🧭 Dial strings containing placeholders cannot join the static pool at
/// all — their address is only known per request — so they are returned as
/// templates instead of being parsed into a hostname that can never dial.
pub(super) fn build_weighted_upstreams(
    config: &ReverseProxyConfig,
) -> (Vec<UpstreamEntry>, Vec<UpstreamEntry>, Vec<String>) {
    let options: Vec<_> = if config.upstream_options.is_empty() {
        config
            .upstreams
            .iter()
            .map(|address| pingclair_core::config::ProxyUpstream {
                address: address.clone(),
                weight: 1,
                backup: false,
            })
            .collect()
    } else {
        config.upstream_options.clone()
    };

    let mut primary = Vec::new();
    let mut backup = Vec::new();
    let mut dynamic_templates = Vec::new();
    for option in options {
        if option.address.contains('{') {
            dynamic_templates.push(option.address);
            continue;
        }
        // ⚖️ Zero drains the upstream: it is left out of the pool, so no
        // policy can pick it. `validate_config` refuses a pool where every
        // primary is drained and any weight above 100, so nothing is clamped
        // here; the `min` only bounds the selector's table should a
        // configuration ever arrive unvalidated.
        //
        // 🤡 Until #266 this was `clamp(1, 100)`: weight 0 became 1, and a
        // backend drained for a cutover kept taking its share of traffic.
        if option.weight == 0 {
            continue;
        }
        let weight = option.weight.min(100);
        let target = if option.backup {
            &mut backup
        } else {
            &mut primary
        };
        match UpstreamSpec::parse(&option.address) {
            Some(spec) => target.push(UpstreamEntry {
                spec,
                weight: weight as usize,
            }),
            None => {
                tracing::warn!(upstream = %option.address, "🧯 Ignoring invalid upstream address")
            }
        }
    }
    (primary, backup, dynamic_templates)
}

/// 🧰 The matcher view of the current request, used to re-check a hoisted
/// guard's element matcher the way dispatch would have.
pub(super) fn guard_matcher_request<'a>(
    session: &'a Session,
    host: &'a str,
    ctx: &'a mut RequestContext,
    path: &'a str,
) -> MatcherRequest<'a> {
    let (vars, auth_claims) = ctx.request_vars.matcher_parts();
    MatcherRequest {
        path,
        method: session.req_header().method.as_str(),
        headers: &session.req_header().headers,
        host,
        addresses: RequestAddresses {
            client_ip: ctx.verified_client_ip,
            remote_ip: ctx.remote_ip,
        },
        protocol: ctx.request_scheme,
        vars: Some(vars),
        auth_claims,
    }
}

/// 🛡️ Collects every `access_control` element in a route's handler tree, in
/// element order, each with the matcher that guards it.
///
/// The precompile node mirrors the handler tree, so the two are walked
/// together: what a guard's element matcher says per request is exactly what
/// dispatch would have asked before running the element (issue #314).
pub(super) fn collect_access_control_guards<'a>(
    handler: &'a HandlerConfig,
    precompile: Option<&MatcherPrecompile>,
    out: &mut Vec<(Option<CompiledMatcher>, &'a AccessControlConfig)>,
) {
    match handler {
        HandlerConfig::AccessControl(config) => out.push((
            precompile.and_then(|node| node.element_matcher.clone()),
            config,
        )),
        HandlerConfig::Pipeline { handlers }
        | HandlerConfig::FirstMatch { handlers }
        | HandlerConfig::HandlePath { handlers, .. } => {
            for (index, element) in handlers.iter().enumerate() {
                collect_access_control_guards(
                    &element.handler,
                    precompile.and_then(|node| node.children.get(index)),
                    out,
                );
            }
        }
        _ => {}
    }
}

/// 🧭 Whether a handler tree contains a reverse proxy (used to make
/// `file_server` stand down when Caddy's directive order would proxy first).
pub(crate) fn contains_reverse_proxy(handler: &HandlerConfig) -> bool {
    match handler {
        HandlerConfig::ReverseProxy(config) => config.subrequest.is_none(),
        HandlerConfig::Pipeline { handlers }
        | HandlerConfig::FirstMatch { handlers }
        | HandlerConfig::HandlePath { handlers, .. } => handlers
            .iter()
            .any(|element| contains_reverse_proxy(&element.handler)),
        _ => false,
    }
}

/// 🔁 Collects every inline proxy target before the route becomes reachable.
pub(super) fn collect_subrequest_plans(
    handler: &HandlerConfig,
    prepared: &mut Vec<Arc<crate::subrequest::PreparedSubrequest>>,
) {
    match handler {
        HandlerConfig::ReverseProxy(config) if config.subrequest.is_some() => {
            if let Some(plan) = crate::subrequest::PreparedSubrequest::new((**config).clone()) {
                prepared.push(Arc::new(plan));
            }
        }
        // 🔐 Direct JSON may still use the legacy handler; it enters the same
        // prepared exchange as the normalized Pingclairfile form.
        HandlerConfig::ForwardAuth(config) => {
            if let Some(plan) =
                crate::subrequest::PreparedSubrequest::new(config.as_reverse_proxy_subrequest())
            {
                prepared.push(Arc::new(plan));
            }
        }
        HandlerConfig::Pipeline { handlers }
        | HandlerConfig::FirstMatch { handlers }
        | HandlerConfig::HandlePath { handlers, .. } => {
            for element in handlers {
                collect_subrequest_plans(&element.handler, prepared);
            }
        }
        HandlerConfig::HandleErrors { errors } => {
            for handlers in errors.values() {
                for handler in handlers {
                    collect_subrequest_plans(handler, prepared);
                }
            }
        }
        HandlerConfig::TryFiles {
            fallback: Some(fallback),
            ..
        } => collect_subrequest_plans(fallback, prepared),
        _ => {}
    }
}

/// 📥 The widest limit any `request_body` handler in this tree could set.
///
/// A route may hold several, each behind its own matcher, and which one runs
/// is a per-request answer. This is the load-time answer to a different
/// question — "what is the most this route could ever allow?" — which is
/// exactly what a check that runs before the matchers do is able to use.
pub(super) fn collect_request_body_ceiling(handler: &HandlerConfig) -> Option<u64> {
    match handler {
        HandlerConfig::RequestBody { max_size, .. } => *max_size,
        HandlerConfig::Pipeline { handlers }
        | HandlerConfig::FirstMatch { handlers }
        | HandlerConfig::HandlePath { handlers, .. } => handlers
            .iter()
            .filter_map(|element| collect_request_body_ceiling(&element.handler))
            // 🔓 Zero means unlimited, so it outranks every finite ceiling
            // rather than losing the comparison to one.
            .reduce(|left, right| {
                if left == 0 || right == 0 {
                    0
                } else {
                    left.max(right)
                }
            }),
        _ => None,
    }
}

/// ⏱️ The deadlines a route's `request_body` handlers could set, in
/// milliseconds, for the seeding described at `initialize_request_limits`.
///
/// Both fields are the *longest* declared value, not the shortest. The seed is
/// what applies when the handler has not run yet — the locally answered body
/// drain runs before dispatch — and a route that says "this upload may take up
/// to 10 minutes" must not be cut off at 2 because a second, matcher-guarded
/// block in the same route mentioned 2.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct RouteBodyTimeouts {
    pub(crate) read_ms: Option<u64>,
    pub(crate) write_ms: Option<u64>,
}

impl RouteBodyTimeouts {
    /// 🔗 Keeps the longer of two candidates per field.
    fn merge(self, other: Self) -> Self {
        Self {
            read_ms: longest(self.read_ms, other.read_ms),
            write_ms: longest(self.write_ms, other.write_ms),
        }
    }
}

/// 🔓 Zero would mean "no deadline" in Caddy's vocabulary, but durations here
/// are already positive-only, so an absent value is the only "unset".
fn longest(left: Option<u64>, right: Option<u64>) -> Option<u64> {
    match (left, right) {
        (Some(left), Some(right)) => Some(left.max(right)),
        (value, None) | (None, value) => value,
    }
}

/// ⏱️ The widest deadlines any `request_body` handler in this tree could set.
pub(super) fn collect_request_body_timeouts(handler: &HandlerConfig) -> RouteBodyTimeouts {
    match handler {
        HandlerConfig::RequestBody {
            read_timeout_ms,
            write_timeout_ms,
            ..
        } => RouteBodyTimeouts {
            read_ms: *read_timeout_ms,
            write_ms: *write_timeout_ms,
        },
        HandlerConfig::Pipeline { handlers }
        | HandlerConfig::FirstMatch { handlers }
        | HandlerConfig::HandlePath { handlers, .. } => handlers
            .iter()
            .map(|element| collect_request_body_timeouts(&element.handler))
            .fold(RouteBodyTimeouts::default(), RouteBodyTimeouts::merge),
        _ => RouteBodyTimeouts::default(),
    }
}

/// 🔁 Resolves one header replacement into a pattern and a replacement string.
///
/// Almost every pattern is a literal, and those were compiled when the
/// configuration was published — this is a lookup. A pattern that carries a
/// placeholder is a different thing: it is not a regex until the request
/// supplies the value, so it is built here, per request. That cost is real and
/// it is the price of the feature; a configuration that does not ask for a
/// per-request pattern never pays it.
///
/// Returns `None` when the pattern is missing or does not compile, having said
/// so — a replacement that cannot run must not silently rewrite nothing.
// 🚨 One argument past the lint's limit: the lookup needs both the route whose
// table it reads and, while an error route runs, which error route (#245).
#[allow(clippy::too_many_arguments)]
pub(crate) fn compiled_header_replacement(
    state: &ProxyState,
    route_index: usize,
    error_route: Option<usize>,
    entry: &pingclair_core::config::HeaderReplacement,
    request_header: &pingora_http::RequestHeader,
    verified_client_ip: Option<&str>,
    scheme: &'static str,
    vars: &crate::http_policy::RequestVars,
) -> Option<(Arc<Regex>, String)> {
    let replacement = if entry.replace.contains('{') {
        resolve_caddy_placeholders(
            &entry.replace,
            request_header,
            verified_client_ip,
            scheme,
            vars,
        )
        .into_owned()
    } else {
        entry.replace.clone()
    };

    if !entry.search_regexp.contains('{') {
        // 🚨 While an error route runs, its own table answers: the header
        // operation belongs to the route body being run, and the table of the
        // route that raised the error is a different configuration (#245).
        let compiled = match error_route {
            Some(index) => state
                .error_routes
                .get(index)
                .and_then(|route| route.regexes.get(&entry.search_regexp).cloned()),
            None => state.route_regex_arc(route_index, &entry.search_regexp),
        };
        return match compiled {
            Some(pattern) => Some((pattern, replacement)),
            None => {
                tracing::warn!(
                    pattern = %entry.search_regexp,
                    "🚫 header replace pattern missing from the active configuration"
                );
                None
            }
        };
    }

    let resolved = resolve_caddy_placeholders(
        &entry.search_regexp,
        request_header,
        verified_client_ip,
        scheme,
        vars,
    );
    match Regex::new(&resolved) {
        Ok(pattern) => Some((Arc::new(pattern), replacement)),
        Err(error) => {
            tracing::warn!(
                pattern = %resolved,
                %error,
                "🚫 header replace pattern did not compile once its placeholders were resolved"
            );
            None
        }
    }
}

pub(crate) fn collect_route_regexes(
    handler: &HandlerConfig,
    regexes: &mut HashMap<String, Arc<Regex>>,
) {
    match handler {
        HandlerConfig::Rewrite {
            regex: Some(pattern),
            ..
        } => match Regex::new(pattern) {
            Ok(regex) => {
                regexes.insert(pattern.clone(), Arc::new(regex));
            }
            Err(error) => tracing::error!(pattern, %error, "🧯 Invalid rewrite regex"),
        },
        // 🏷️ Both header directives search with a regex, and both are compiled
        // here for the same reason: the pattern is known at load and can never
        // change per request.
        HandlerConfig::RequestHeaders { replace, .. } | HandlerConfig::Headers { replace, .. } => {
            for replacement in replace {
                // 🧭 A pattern with a placeholder in it only becomes a pattern
                // once the request supplies the value, so there is nothing to
                // compile here. Those are built per request instead — the cost
                // of a feature that asks for a different pattern each time.
                if replacement.search_regexp.contains('{') {
                    continue;
                }
                match Regex::new(&replacement.search_regexp) {
                    Ok(regex) => {
                        regexes.insert(replacement.search_regexp.clone(), Arc::new(regex));
                    }
                    Err(error) => tracing::error!(
                        pattern = %replacement.search_regexp,
                        %error,
                        "🧯 Invalid request_header replace regex"
                    ),
                }
            }
        }
        // 🔁 A retry predicate's regex is compiled here for a sharper reason
        // than the rest: it is only ever consulted *after* an attempt has
        // already failed, so compiling it lazily would put the cost exactly
        // where the machine can least afford it.
        HandlerConfig::ReverseProxy(proxy) => {
            // 🔁 A request-side rewrite (`header_up >Name find replacement`)
            // searches with a regex exactly as the response side does, and it
            // is compiled here for the same reason: the pattern is known at
            // load and cannot change per request (#311).
            for replacement in &proxy.headers_up_replace {
                if replacement.search_regexp.contains('{') {
                    continue;
                }
                match Regex::new(&replacement.search_regexp) {
                    Ok(regex) => {
                        regexes.insert(replacement.search_regexp.clone(), Arc::new(regex));
                    }
                    Err(error) => tracing::error!(
                        pattern = %replacement.search_regexp,
                        %error,
                        "🧯 Invalid header_up replace regex"
                    ),
                }
            }
            for predicate in &proxy.retry.retry_match {
                predicate.for_each_regex(&mut |pattern| match Regex::new(pattern) {
                    Ok(regex) => {
                        regexes.insert(pattern.to_string(), Arc::new(regex));
                    }
                    Err(error) => {
                        tracing::error!(pattern, %error, "🧯 Invalid lb_retry_match regex")
                    }
                });
            }
        }
        HandlerConfig::Pipeline { handlers }
        | HandlerConfig::FirstMatch { handlers }
        | HandlerConfig::HandlePath { handlers, .. } => {
            for element in handlers {
                collect_route_regexes(&element.handler, regexes);
            }
        }
        _ => {}
    }
}

/// 🧭 Renders a Caddy-compatible template with the functions the tutorial
/// relies on: `now` plus the `date` filter (Go layouts) and `include`.
pub(crate) fn render_template(source: &str, root: &str) -> Result<String, String> {
    use minijinja::{Environment, Error, ErrorKind};
    use std::io::Read as _;

    const MAX_INCLUDE_BYTES: u64 = 1024 * 1024;

    let source = normalize_variable_calls(&normalize_filter_calls(source));
    let root_owned = root.to_string();
    let mut env = Environment::new();
    env.add_filter("date", move |_value: String, layout: String| {
        let format = go_layout_to_chrono(&layout);
        Ok(chrono::Local::now().format(&format).to_string())
    });
    let include_root = root_owned;
    env.add_function("include", move |path: String| {
        let root_path = std::path::Path::new(&include_root);
        let target =
            pingclair_core::percent::resolve_under_root(root_path, &path).ok_or_else(|| {
                Error::new(
                    ErrorKind::InvalidOperation,
                    "template include path escapes root",
                )
            })?;
        let canonical_root = std::fs::canonicalize(root_path)
            .map_err(|error| Error::new(ErrorKind::InvalidOperation, error.to_string()))?;
        let canonical_target = std::fs::canonicalize(&target)
            .map_err(|error| Error::new(ErrorKind::InvalidOperation, error.to_string()))?;
        if !canonical_target.starts_with(&canonical_root) {
            return Err(Error::new(
                ErrorKind::InvalidOperation,
                "template include path escapes root",
            ));
        }
        let file = std::fs::File::open(&canonical_target)
            .map_err(|error| Error::new(ErrorKind::InvalidOperation, error.to_string()))?;
        let meta = file
            .metadata()
            .map_err(|error| Error::new(ErrorKind::InvalidOperation, error.to_string()))?;
        if !meta.is_file() {
            return Err(Error::new(
                ErrorKind::InvalidOperation,
                "template include target is not a regular file",
            ));
        }
        let mut bytes = Vec::new();
        file.take(MAX_INCLUDE_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|error| Error::new(ErrorKind::InvalidOperation, error.to_string()))?;
        if bytes.len() as u64 > MAX_INCLUDE_BYTES {
            return Err(Error::new(
                ErrorKind::InvalidOperation,
                "template include exceeds maximum size",
            ));
        }
        String::from_utf8(bytes)
            .map_err(|error| Error::new(ErrorKind::InvalidOperation, error.to_string()))
    });
    let template = env
        .template_from_str(&source)
        .map_err(|error| error.to_string())?;
    template
        .render(minijinja::context!())
        .map_err(|error| error.to_string())
}

/// 🧭 Caddy writes filters as `| date "layout"`; Jinja (minijinja) wants
/// `| date("layout")`. Rewriting the quoted argument form keeps Caddy
/// templates readable while the engine accepts them.
pub(super) fn normalize_filter_calls(source: &str) -> String {
    let mut output = String::new();
    let mut rest = source;
    while let Some(pipe) = rest.find("| ") {
        output.push_str(&rest[..pipe]);
        rest = &rest[pipe + 2..];
        let name_end = rest
            .find(|character: char| !character.is_ascii_alphanumeric() && character != '_')
            .unwrap_or(rest.len());
        let name = &rest[..name_end];
        rest = &rest[name_end..];
        if let Some(after_space) = rest.strip_prefix(" \"")
            && let Some(quote_end) = after_space.find('"')
        {
            let argument = &after_space[..quote_end];
            output.push_str(&format!("| {name}(\"{argument}\")"));
            rest = &after_space[quote_end + 1..];
        } else {
            output.push_str(&format!("| {name}"));
        }
    }
    output.push_str(rest);
    output
}

/// 🧭 Caddy also writes bare function calls as `{{include "path"}}`; Jinja
/// needs parentheses. This rewrites the leading `{{name "arg"` form.
fn normalize_variable_calls(source: &str) -> String {
    let mut output = String::new();
    let mut rest = source;
    while let Some(open) = rest.find("{{") {
        output.push_str(&rest[..open + 2]);
        rest = &rest[open + 2..];
        let name_end = rest
            .find(|character: char| !character.is_ascii_alphanumeric() && character != '_')
            .unwrap_or(rest.len());
        output.push_str(&rest[..name_end]);
        rest = &rest[name_end..];
        if let Some(after_space) = rest.strip_prefix(" \"")
            && let Some(quote_end) = after_space.find('"')
        {
            output.push_str(&format!("(\"{}\")", &after_space[..quote_end]));
            rest = &after_space[quote_end + 1..];
        }
    }
    output.push_str(rest);
    output
}

/// 🧭 Translates Go's reference time layout into a chrono/strftime format.
///
/// Caddy templates use Go layouts (`"Mon Jan 2 15:04:05 MST 2006"`); the
/// tutorial's `date` filter passes one through verbatim, so the common
/// tokens are mapped here.
pub(super) fn go_layout_to_chrono(layout: &str) -> String {
    layout
        .replace("MST", "%Z")
        .replace("Mon", "%a")
        .replace("Jan", "%b")
        .replace("2006", "%Y")
        .replace("02", "%d")
        .replace("15", "%H")
        .replace("04", "%M")
        .replace("05", "%S")
        .replace('2', "%-d")
}

/// 🗂️ Precompiled `file_server` node bound to either one static backend or
/// dynamic per-request `{http.vars.fs}` selection.
pub(crate) enum CompiledFileServer {
    Static(Arc<pingclair_static::FileServer>),
    Dynamic {
        local: Arc<pingclair_static::FileServer>,
        by_name: HashMap<String, Arc<pingclair_static::FileServer>>,
    },
}

impl CompiledFileServer {
    /// 🔎 Selects the compiled backend for this request.
    ///
    /// Returns `None` when a dynamic `{http.vars.fs}` names an unregistered
    /// backend (fail closed, never falling back to local disk).
    pub(crate) fn select(
        &self,
        fs_var: Option<&str>,
    ) -> Option<&Arc<pingclair_static::FileServer>> {
        match self {
            Self::Static(server) => Some(server),
            Self::Dynamic { local, by_name } => match fs_var {
                None | Some("") => Some(local),
                Some(name) => by_name.get(name),
            },
        }
    }

    /// 💾 Default server handle kept for `ProxyState::file_servers`.
    pub(crate) fn default_server(&self) -> &Arc<pingclair_static::FileServer> {
        match self {
            Self::Static(server) => server,
            Self::Dynamic { local, .. } => local,
        }
    }
}

fn build_compiled_file_server_for_node(
    handler: &HandlerConfig,
    site: &ServerConfig,
    filesystems: &pingclair_static::FilesystemRegistry,
) -> Option<CompiledFileServer> {
    let HandlerConfig::FileServer {
        root,
        index,
        browse,
        browse_limit,
        compress,
        precompressed,
        hide,
        status,
        pass_thru: _,
        canonical_uris,
        etag_file_extensions,
        negotiate,
        fs,
    } = handler
    else {
        return None;
    };
    let build = |backend: Arc<dyn pingclair_static::Filesystem>| {
        Arc::new(pingclair_static::FileServer::new(
            pingclair_static::FileServerConfig::from_handler(
                root,
                index,
                *browse,
                *browse_limit,
                *compress,
                precompressed,
                hide,
                *status,
                *canonical_uris,
                etag_file_extensions,
                negotiate,
            )
            .with_site_encode(site)
            .with_filesystem(backend),
        ))
    };
    match fs.as_deref() {
        None | Some("") | Some("{http.vars.fs}") | Some("{vars.fs}") => {
            let local = build(filesystems.local());
            let mut by_name = HashMap::new();
            for (name, backend) in filesystems.iter() {
                by_name.insert(name.to_string(), build(Arc::clone(backend)));
            }
            // 🛡️ Always stay Dynamic so an unknown runtime `{http.vars.fs}`
            // fails closed even when `global.filesystems` declares no entries.
            Some(CompiledFileServer::Dynamic { local, by_name })
        }
        Some(name) => {
            let Some(backend) = filesystems.get(name) else {
                tracing::error!(
                    fs = name,
                    "🚫 FileServer references unregistered filesystem backend; failing closed"
                );
                return None;
            };
            Some(CompiledFileServer::Static(build(backend)))
        }
    }
}

/// 📂 Builds a compiled file server for the first `file_server` in a handler tree.
pub(crate) fn build_compiled_file_server(
    handler: &HandlerConfig,
    site: &ServerConfig,
    filesystems: &pingclair_static::FilesystemRegistry,
) -> Option<CompiledFileServer> {
    let target = find_file_server_config(handler)?;
    build_compiled_file_server_for_node(target, site, filesystems)
}

/// 📂 Collects a [`CompiledFileServer`] for every `FileServer` node in a
/// handler tree, keyed by `handler as *const HandlerConfig as usize`.
pub(crate) fn collect_file_servers(
    handler: &HandlerConfig,
    site: &ServerConfig,
    filesystems: &pingclair_static::FilesystemRegistry,
    into: &mut HashMap<usize, Option<Arc<CompiledFileServer>>>,
) {
    match handler {
        HandlerConfig::FileServer { .. } => {
            let compiled =
                build_compiled_file_server_for_node(handler, site, filesystems).map(Arc::new);
            into.insert(handler as *const HandlerConfig as usize, compiled);
        }
        HandlerConfig::Pipeline { handlers }
        | HandlerConfig::FirstMatch { handlers }
        | HandlerConfig::HandlePath { handlers, .. } => {
            for element in handlers {
                collect_file_servers(&element.handler, site, filesystems, into);
            }
        }
        HandlerConfig::TryFiles {
            fallback: Some(fallback),
            ..
        } => {
            collect_file_servers(fallback, site, filesystems, into);
        }
        _ => {}
    }
}

/// Find the first `FileServer` config in a handler tree, recursing through
/// `Pipeline`/`Handle`/`HandlePath` wrappers. Returns the `FileServer`
/// handler node itself so the caller can destructure its fields.
fn find_file_server_config(handler: &HandlerConfig) -> Option<&HandlerConfig> {
    match handler {
        HandlerConfig::FileServer { .. } => Some(handler),
        HandlerConfig::Pipeline { handlers }
        | HandlerConfig::FirstMatch { handlers }
        | HandlerConfig::HandlePath { handlers, .. } => handlers
            .iter()
            .find_map(|element| find_file_server_config(&element.handler)),
        _ => None,
    }
}

/// 🚦 Collects every `rate_limit` element in a route's handler tree, in
/// element order, each with the matcher that guards it.
///
/// Same mirror walk as [`collect_access_control_guards`], for the same reason
/// (issue #314).
pub(super) fn collect_rate_limit_guards(
    handler: &HandlerConfig,
    precompile: Option<&MatcherPrecompile>,
    route: &str,
    out: &mut Vec<(Option<CompiledMatcher>, crate::rate_limit::RateLimitConfig)>,
) {
    match handler {
        HandlerConfig::RateLimit {
            requests,
            window_secs,
            by_ip,
            burst,
            key,
            dry_run,
        } => out.push((
            precompile.and_then(|node| node.element_matcher.clone()),
            crate::rate_limit::RateLimitConfig {
                requests_per_window: *requests,
                window: std::time::Duration::from_secs(*window_secs),
                key: key.clone().unwrap_or(if *by_ip {
                    pingclair_core::config::RateLimitKey::Ip
                } else {
                    pingclair_core::config::RateLimitKey::Global
                }),
                burst: *burst,
                dry_run: *dry_run,
                route: route.to_string(),
            },
        )),
        HandlerConfig::Pipeline { handlers }
        | HandlerConfig::FirstMatch { handlers }
        | HandlerConfig::HandlePath { handlers, .. } => {
            for (index, element) in handlers.iter().enumerate() {
                collect_rate_limit_guards(
                    &element.handler,
                    precompile.and_then(|node| node.children.get(index)),
                    route,
                    out,
                );
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod template_include_tests {
    use super::render_template;

    #[test]
    fn include_allows_in_root_partial_and_rejects_traversal_and_oversized_files() {
        let parent = tempfile::tempdir().unwrap();
        let root = parent.path().join("www");
        std::fs::create_dir(&root).unwrap();
        std::fs::write(parent.path().join("secret.txt"), "top-secret").unwrap();
        std::fs::write(root.join("part.html"), "in-root-ok").unwrap();
        std::fs::write(root.join("huge.txt"), vec![b'a'; 1024 * 1024 + 1]).unwrap();
        std::fs::create_dir(root.join("subdir")).unwrap();

        let root_str = root.to_str().unwrap();
        assert_eq!(
            render_template("{{include \"/part.html\"}}", root_str).unwrap(),
            "in-root-ok"
        );
        assert_eq!(
            render_template("{{include \"part.html\"}}", root_str).unwrap(),
            "in-root-ok"
        );
        assert!(render_template("{{include \"../secret.txt\"}}", root_str).is_err());
        assert!(render_template("{{include \"/etc/passwd\"}}", root_str).is_err());
        assert!(render_template("{{include \"/huge.txt\"}}", root_str).is_err());
        assert!(render_template("{{include \"/subdir\"}}", root_str).is_err());

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(parent.path().join("secret.txt"), root.join("link.txt"))
                .unwrap();
            assert!(render_template("{{include \"/link.txt\"}}", root_str).is_err());
        }
    }
}
