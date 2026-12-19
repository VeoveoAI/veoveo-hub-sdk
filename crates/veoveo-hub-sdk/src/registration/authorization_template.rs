//! Inverse matching for the native MCP route profile, distinct from policy selectors.
//! Domain address parsers still admit the captured field values.
use std::collections::{BTreeMap, BTreeSet};
use veoveo_types::{ResourceTemplateUri, ResourceUri, UriSegment};

use super::authorization_decision::{self, Path};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum VariableMode {
    Scalar,
    Tail,
}

pub(crate) struct AuthorizationTemplate<'a> {
    scheme: &'a str,
    authority: &'a str,
    path: Vec<Path<&'a str>>,
    query: BTreeSet<&'a str>,
    trailing_slash: bool,
}

impl<'a> AuthorizationTemplate<'a> {
    /// Admit exactly the native route profile: literal root, whole scalar path
    /// segments, a terminal reserved tail and one terminal optional query expansion.
    pub(crate) fn parse(template: &'a ResourceTemplateUri) -> Option<Self> {
        let wire = template.as_str();
        let mut variables = BTreeSet::new();
        let (path_wire, query) = if let Some((path, query)) = wire.split_once("{?") {
            let names = query.strip_suffix('}')?;
            let mut query = BTreeSet::new();
            for name in names.split(',') {
                if !variable(name) || !variables.insert(name) || !query.insert(name) {
                    return None;
                }
            }
            (path, query)
        } else {
            (wire, BTreeSet::new())
        };
        let (scheme, rest) = path_wire.split_once("://")?;
        let (authority, path_wire) = rest
            .split_once('/')
            .map_or((rest, None), |(root, path)| (root, Some(path)));
        let root = ResourceUri::new(format!("{scheme}://{authority}")).ok()?;
        let root_parts = root.components().ok()?;
        if root_parts.scheme() != scheme
            || root_parts.authority() != authority
            || root_parts.has_query()
            || root_parts.path_segments().next().is_some()
        {
            return None;
        }
        if path_wire.is_some_and(|path| path.starts_with('/')) {
            return None;
        }
        let trailing_slash = path_wire.is_some_and(|path| path.is_empty() || path.ends_with('/'));
        let path_wire = path_wire.map(|path| {
            if trailing_slash {
                path.strip_suffix('/').unwrap_or(path)
            } else {
                path
            }
        });
        let mut path = Vec::new();
        if let Some(path_wire) = path_wire.filter(|path| !path.is_empty()) {
            let segments: Vec<_> = path_wire.split('/').collect();
            for (index, segment) in segments.iter().enumerate() {
                if let Some(name) = segment
                    .strip_prefix("{+")
                    .and_then(|part| part.strip_suffix('}'))
                {
                    if !variable(name) || !variables.insert(name) || index + 1 != segments.len() {
                        return None;
                    }
                    path.push(Path::Tail);
                } else if let Some(name) = segment
                    .strip_prefix('{')
                    .and_then(|part| part.strip_suffix('}'))
                {
                    if !variable(name) || !variables.insert(name) {
                        return None;
                    }
                    path.push(Path::Scalar);
                } else {
                    if segment.is_empty()
                        || segment.contains(['{', '}', '?', '#', '%'])
                        || UriSegment::new(*segment).is_err()
                    {
                        return None;
                    }
                    path.push(Path::Literal(*segment));
                }
            }
        }
        Some(Self {
            scheme,
            authority,
            path,
            query,
            trailing_slash,
        })
    }

    pub(crate) fn scheme(&self) -> &str {
        self.scheme
    }
    #[cfg(feature = "server")]
    pub(crate) fn authority(&self) -> &str {
        self.authority
    }

    pub(crate) fn matches(&self, uri: &ResourceUri) -> bool {
        let Ok(parts) = uri.components() else {
            return false;
        };
        if !authorization_decision::same_root(
            &(parts.scheme(), parts.authority()),
            &(self.scheme, self.authority),
        ) {
            return false;
        }
        let segments: Vec<_> = parts.path_segments().collect();
        authorization_decision::matches_view(
            authorization_decision::TemplateView {
                path: &self.path,
                query: &self.query,
                trailing_slash: self.trailing_slash,
            },
            authorization_decision::ResourceView {
                segments: &segments,
                has_query: parts.has_query(),
                query_empty: parts.query_parameters().is_empty(),
                query: parts.query_parameters().keys(),
            },
        )
    }

    /// The description-pair profile uses the native parser's whole path
    /// variables, including a terminal reserved tail. Queries cannot participate.
    pub(crate) fn pair_variables<'t>(
        &self,
        template: &'t ResourceTemplateUri,
    ) -> Option<BTreeMap<&'t str, VariableMode>> {
        if !self.query.is_empty() {
            return None;
        }
        let mut names = template.variables();
        let mut variables = BTreeMap::new();
        for part in &self.path {
            let mode = match part {
                Path::Literal(_) => continue,
                Path::Scalar => VariableMode::Scalar,
                Path::Tail => VariableMode::Tail,
            };
            if variables.insert(names.next()?, mode).is_some() {
                return None;
            }
        }
        (!variables.is_empty() && names.next().is_none()).then_some(variables)
    }

    /// Whether addresses in this pair's profile can overlap another native
    /// template. Native authorization admits zero-length tails and optional
    /// queries. A pair itself requires a nonempty reserved tail. This comparison
    /// uses the same parsed fixed prefixes for scalar and tail routes.
    pub(crate) fn pair_overlaps(&self, other: &Self) -> bool {
        if self.scheme != other.scheme
            || self.authority != other.authority
            || other.trailing_slash && !self.trailing_slash
        {
            return false;
        }
        let source_tail = matches!(self.path.last(), Some(Path::Tail));
        let other_tail = matches!(other.path.last(), Some(Path::Tail));
        let source_fixed = self.path.len() - usize::from(source_tail);
        let other_fixed = other.path.len() - usize::from(other_tail);
        let source_min =
            self.path.len() + usize::from(self.trailing_slash && !other.trailing_slash);
        // Non-tail paths have an exact length. Both tail paths have a suffix
        // of unconstrained length after their fixed prefixes.
        if (!source_tail && !other_tail && source_min != other_fixed)
            || (!source_tail && other_tail && source_min < other_fixed)
            || (source_tail && !other_tail && source_min > other_fixed)
        {
            return false;
        }
        self.path[..source_fixed].iter().zip(&other.path[..other_fixed]).all(|(left,right)|!matches!((left,right),(Path::Literal(left),Path::Literal(right)) if left!=right))
    }

    /// Capture the native path variables, preserving reserved-tail segment
    /// boundaries. Require the Core expansion to reconstruct the original URI.
    pub(crate) fn pair_values(
        &self,
        template: &ResourceTemplateUri,
        uri: &ResourceUri,
    ) -> Option<BTreeMap<String, String>> {
        self.pair_variables(template)?;
        let parts = uri.components().ok()?;
        if parts.has_query() || !self.matches(uri) {
            return None;
        }
        let mut segments = parts.path_segments().collect::<Vec<_>>();
        if self.trailing_slash {
            segments.pop()?;
        }
        let mut segments = segments.into_iter();
        let mut variables = template.variables();
        let mut values = BTreeMap::new();
        for part in &self.path {
            match part {
                Path::Literal(_) => {
                    segments.next()?;
                }
                Path::Scalar => {
                    let segment = segments.next()?.into_owned();
                    UriSegment::new(&segment).ok()?;
                    values.insert(variables.next()?.to_owned(), segment);
                }
                Path::Tail => {
                    let tail = segments
                        .by_ref()
                        .map(|segment| {
                            let segment = segment.into_owned();
                            if segment.contains(['/', '\\']) || UriSegment::new(&segment).is_err() {
                                return None;
                            }
                            Some(segment)
                        })
                        .collect::<Option<Vec<_>>>()?;
                    if tail.is_empty() {
                        return None;
                    }
                    values.insert(variables.next()?.to_owned(), tail.join("/"));
                }
            }
        }
        if variables.next().is_some()
            || segments.next().is_some()
            || template.expand_scalars(&values).ok().as_ref() != Some(uri)
        {
            return None;
        }
        Some(values)
    }
}

fn variable(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.'))
}

impl authorization_decision::Segment<&str> for std::borrow::Cow<'_, str> {
    fn is_empty(&self) -> bool {
        self.as_ref().is_empty()
    }

    fn literal_eq(&self, literal: &&str) -> bool {
        self.as_ref() == *literal
    }
}

impl<'a> authorization_decision::Cursor<&'a str>
    for std::collections::btree_map::Keys<'a, String, String>
{
    fn next(&mut self) -> Option<&'a str> {
        Iterator::next(self).map(String::as_str)
    }
}

impl<'a> authorization_decision::AllowedQuery<&'a str> for BTreeSet<&str> {
    fn is_empty(&self) -> bool {
        self.is_empty()
    }

    fn contains(&self, name: &&'a str) -> bool {
        self.contains(*name)
    }
}
