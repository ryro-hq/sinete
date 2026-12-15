//! NGINX accepts no route that the table lacks.
//!
//! The generated cases show that NGINX treats the table's routes as the table
//! says. They cannot show a route that only NGINX knows. This test reads the
//! route maps of the gateway's template, writes out paths that each pattern
//! accepts and looks them up in the table. It reads only the forms the template
//! uses and fails on any other, so a new form is never skipped.

#![allow(clippy::expect_used)]

use std::fs;
use std::iter::Peekable;
use std::path::PathBuf;
use std::str::Chars;

use sinete_core::routes::{self, Class};

const TEMPLATE: &str = "deploy/custody-gateway/default.conf.template";

/// The source of every route map.
const SOURCE: &str = "\"$request_method:$request_uri\"";

/// The route maps and the classes their routes may have.
const MAPS: [(&str, &[Class]); 5] = [
    ("$vault_route", &[Class::Upload]),
    ("$vault_login_route", &[Class::Login]),
    ("$vault_machine_route", &[Class::Machine]),
    ("$vault_discovery_route", &[Class::Discovery]),
    ("$console_route", &[Class::Page, Class::Download]),
];

/// The maps besides the route maps that read the target. One decides on the
/// media type of a route that is already chosen, the other on the form of the
/// request line. Neither can make a route.
const OTHER_MAPS: [&str; 2] = ["$login_media_allowed", "$origin_form"];

/// NGINX variables that hold the target or a part of it. `arg_` starts a name.
const TARGET_VARIABLES: [&str; 8] = [
    "request",
    "request_uri",
    "uri",
    "document_uri",
    "args",
    "query_string",
    "is_args",
    "request_filename",
];

/// Directives that change the target or serve a file for it.
const TARGET_DIRECTIVES: [&str; 4] = ["rewrite ", "try_files ", "alias ", "root "];

/// The locations, which the replayed cases cover. Another one could serve a
/// route that is in no map.
const LOCATIONS: [&str; 5] = [
    "~ ^/a1(?:$|/upload(?:\\.css|\\.js)?$)",
    "/",
    "@vault_login",
    "@vault_machine",
    "@vault_discovery",
];

/// A repeat without an upper bound is tried at this length.
const LONG: usize = 64;

type Pattern<'a> = Peekable<Chars<'a>>;

/// One `map` block of the template.
struct Map<'a> {
    source: &'a str,
    variable: &'a str,
    lines: Vec<&'a str>,
}

/// Whether `text` names an NGINX variable that holds the target. `${NAME}` is
/// filled in before NGINX starts and is not one.
fn reads_target(text: &str) -> bool {
    text.split('$').skip(1).any(|after| {
        let name: String = after
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        TARGET_VARIABLES.contains(&name.as_str()) || name.starts_with("arg_")
    })
}

fn template() -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(TEMPLATE);
    fs::read_to_string(path).expect("read the template")
}

/// Every text in `left` followed by every text in `right`.
fn joined(left: &[String], right: &[String]) -> Vec<String> {
    left.iter()
        .flat_map(|start| right.iter().map(move |end| format!("{start}{end}")))
        .collect()
}

/// The characters of a class, after its `[`.
fn class(pattern: &mut Pattern<'_>) -> Result<Vec<char>, String> {
    let mut members = Vec::new();
    loop {
        match pattern.next() {
            Some(']') if !members.is_empty() => return Ok(members),
            None | Some('^' | '\\' | '[' | ']') => return Err("a class it cannot read".into()),
            Some('-') if pattern.peek() != Some(&']') => return Err("a misplaced hyphen".into()),
            Some(first) => {
                let mut rest = pattern.clone();
                let last = (rest.next() == Some('-'))
                    .then(|| rest.next())
                    .flatten()
                    .filter(|last| *last != ']');
                if let Some(last) = last {
                    *pattern = rest;
                    members.extend(first..=last);
                } else {
                    members.push(first);
                }
            }
        }
    }
}

/// How often the atom before may occur: the least and the most.
fn repeat(pattern: &mut Pattern<'_>) -> Result<(usize, usize), String> {
    let bounds = match pattern.peek() {
        Some('?') => (0, 1),
        Some('*') => (0, LONG),
        Some('+') => (1, LONG),
        Some('{') => {
            let text: String = pattern.by_ref().skip(1).take_while(|c| *c != '}').collect();
            let (least, most) = text.split_once(',').unwrap_or((&text, &text));
            let number = |text: &str| text.parse().map_err(|_| format!("the repeat {{{text}}}"));
            return Ok((number(least)?, number(most)?));
        }
        _ => return Ok((1, 1)),
    };
    pattern.next();
    if matches!(pattern.peek(), Some('?' | '+' | '*' | '{')) {
        return Err("a repeat of a repeat".into());
    }
    Ok(bounds)
}

/// Texts the pattern accepts up to its end or the `)` of its group. Every
/// alternative is written out. A class gives its character number `pick`, so a
/// caller that tries every `pick` has seen every character.
///
/// `depth` counts the groups around. NGINX anchors `^` and `$` to the first and
/// the last alternative only, so an alternative outside every group is refused.
fn texts(pattern: &mut Pattern<'_>, pick: usize, depth: usize) -> Result<Vec<String>, String> {
    let mut done = Vec::new();
    let mut current = vec![String::new()];
    while let Some(next) = pattern.next_if(|c| *c != ')') {
        let atom = match next {
            '|' if depth == 0 => return Err("a top-level alternative".into()),
            '|' => {
                done.append(&mut current);
                current.push(String::new());
                continue;
            }
            '(' => {
                if pattern.next() != Some('?') || pattern.next() != Some(':') {
                    return Err("a group that is not (?:...)".into());
                }
                let inner = texts(pattern, pick, depth + 1)?;
                if pattern.next() != Some(')') {
                    return Err("a group without an end".into());
                }
                inner
            }
            '[' => {
                let list = class(pattern)?;
                vec![list[pick % list.len()].to_string()]
            }
            '\\' => match pattern.next() {
                Some(c) if c.is_ascii_punctuation() => vec![c.to_string()],
                other => return Err(format!("the escape {other:?}")),
            },
            '.' => vec![["x", "/", "?", "&", "=", "%"][pick % 6].to_owned()],
            '^' | '$' | '*' | '+' | '?' | '{' | '}' | ']' => return Err(format!("a bare {next}")),
            literal => vec![literal.to_string()],
        };
        let (least, most) = repeat(pattern)?;
        let mut repeated = Vec::new();
        for count in [least, most] {
            let many = match count {
                0 => vec![String::new()],
                1 => atom.clone(),
                // The copies could differ, and these would all be the same.
                _ if atom.len() > 1 => return Err("a repeat of alternatives".into()),
                _ => atom.iter().map(|text| text.repeat(count)).collect(),
            };
            repeated.extend(many);
        }
        repeated.dedup();
        current = joined(&current, &repeated);
    }
    done.append(&mut current);
    Ok(done)
}

/// Requests, as `METHOD:target`, that a pattern of a route map accepts.
fn requests(pattern: &str) -> Result<Vec<String>, String> {
    let body = pattern
        .strip_prefix("~^")
        .and_then(|rest| rest.strip_suffix('$'))
        .ok_or("a pattern that is not ~^...$")?;
    let mut all = Vec::new();
    // No class has more characters than there are in ASCII.
    for pick in 0..128 {
        let mut rest = body.chars().peekable();
        all.extend(texts(&mut rest, pick, 0)?);
        if rest.next().is_some() {
            return Err("a ) without a group".into());
        }
    }
    all.sort();
    all.dedup();
    Ok(all)
}

fn maps(template: &str) -> Result<Vec<Map<'_>>, String> {
    let mut found = Vec::new();
    let mut lines = template.lines();
    while let Some(line) = lines.next() {
        let Some(head) = line.trim_start().strip_prefix("map ") else {
            continue;
        };
        let (source, variable) = head
            .strip_suffix(" {")
            .and_then(|head| head.rsplit_once(' '))
            .ok_or_else(|| format!("cannot read the map {line:?}"))?;
        let body = lines
            .by_ref()
            .map(str::trim)
            .take_while(|line| *line != "}")
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .collect();
        found.push(Map {
            source,
            variable,
            lines: body,
        });
    }
    Ok(found)
}

/// What the template accepts and the table does not, or cannot be read.
fn check(template: &str) -> Result<(), String> {
    let locations: Vec<&str> = template
        .lines()
        .filter_map(|line| line.trim().strip_prefix("location"))
        .map(|line| line.trim_end_matches('{').trim())
        .collect();
    if locations != LOCATIONS {
        return Err(format!("the locations are {locations:?}"));
    }
    let mut in_map = false;
    for line in template.lines().map(str::trim) {
        if line.starts_with('#') {
            continue;
        }
        if line.starts_with("map ") {
            in_map = true;
        } else if in_map {
            in_map = line != "}";
        } else if reads_target(line) {
            return Err(format!("{line:?} reads the target outside a route map"));
        } else if TARGET_DIRECTIVES.iter().any(|name| line.starts_with(name)) {
            return Err(format!("{line:?} changes the target"));
        }
    }
    let maps = maps(template)?;
    let mut seen = Vec::new();
    for Map {
        source,
        variable,
        lines,
    } in &maps
    {
        if !reads_target(source) || OTHER_MAPS.contains(variable) {
            continue;
        }
        let classes = MAPS.iter().find(|(name, _)| name == variable);
        let Some((name, classes)) = classes.filter(|_| *source == SOURCE) else {
            return Err(format!("{variable} is a map of {source}, not a known one"));
        };
        seen.push(*name);
        for line in lines {
            if *line == "default 0;" {
                continue;
            }
            let pattern = line
                .strip_suffix(" 1;")
                .map(|text| text.trim_matches('"'))
                .ok_or_else(|| format!("{variable}: cannot read {line:?}"))?;
            let accepted = requests(pattern).map_err(|why| format!("{variable}: {line}: {why}"))?;
            for request in accepted {
                let (method, target) = request
                    .split_once(':')
                    .ok_or_else(|| format!("{variable}: {line}: no method"))?;
                let found = routes::find(method, target.as_bytes());
                if !found.is_some_and(|route| classes.contains(&route.class)) {
                    return Err(format!(
                        "{variable} accepts {method} {target}, which the table gives to {:?}",
                        found.map(|route| route.id),
                    ));
                }
            }
        }
    }
    if seen != MAPS.map(|(name, _)| name) {
        return Err(format!("the route maps are {seen:?}"));
    }
    Ok(())
}

#[test]
fn only_target_variables_count() {
    for text in [
        "$request",
        "$uri;",
        "\"$request_method:$request_uri\"",
        "$arg_x",
        "($args)",
    ] {
        assert!(reads_target(text), "{text}");
    }
    for text in [
        "$request_method",
        "$http_host",
        "${PUBLIC_HOST}",
        "$urix",
        "no variable",
    ] {
        assert!(!reads_target(text), "{text}");
    }
}

#[test]
fn nginx_maps_accept_only_routes_in_the_table() {
    assert_eq!(check(&template()), Ok(()));
}

/// The check fails for a route or a form that is added to the template only.
#[test]
fn a_route_only_nginx_knows_is_found() {
    let template = template();
    let anchor = "    ~^POST:/devices$ 1;\n";
    assert_eq!(template.matches(anchor).count(), 1);
    for (line, why) in [
        ("~^POST:/new$ 1;", "accepts POST /new,"),
        ("~^GET:/devices$ 1;", "accepts GET /devices,"),
        ("~^POST:/(?:devices|new)$ 1;", "accepts POST /new,"),
        ("~^POST:/devices(?:/x)?$ 1;", "accepts POST /devices/x,"),
        (
            "~^POST:/admin/users/[0-9a-z-]+/disable$ 1;",
            "accepts POST /admin/users/g",
        ),
        ("~^POST:/devices 1;", "not ~^...$"),
        ("~*^POST:/devices$ 1;", "not ~^...$"),
        ("POST:/new 1;", "not ~^...$"),
        ("~^POST:/(devices)$ 1;", "a group that is not"),
        ("~^POST:/\\w$ 1;", "the escape"),
        ("~^POST:/(?:a|b){2}$ 1;", "a repeat of alternatives"),
        ("~^POST:/[^/]$ 1;", "a class it cannot read"),
        ("~^POST:/devices$ $other;", "cannot read"),
        ("~^POST:/devices|GET:/new$ 1;", "a top-level alternative"),
        ("include more.conf;", "cannot read"),
    ] {
        let changed = template.replace(anchor, &format!("{anchor}    {line}\n"));
        let error = check(&changed).expect_err(line);
        assert!(error.contains(why), "{line}: {error}");
    }
    for (added, why) in [
        (
            "map $request_uri $new {\n    default 0;\n}\n",
            "not a known one",
        ),
        (
            "map $request $new {\n    default 0;\n}\n",
            "not a known one",
        ),
        ("map $args $new {\n    default 0;\n}\n", "not a known one"),
        ("map $arg_x $new {\n    default 0;\n}\n", "not a known one"),
        (
            "if ($request_uri ~ ^/new$) { return 418; }\n",
            "outside a route map",
        ),
        ("set $target $uri;\n", "outside a route map"),
        ("rewrite ^/new$ /devices;\n", "changes the target"),
        ("location = /new {\n}\n", "the locations are"),
        ("location /new\n{\n}\n", "the locations are"),
    ] {
        let error = check(&format!("{template}{added}")).expect_err(added);
        assert!(error.contains(why), "{added}: {error}");
    }
}
