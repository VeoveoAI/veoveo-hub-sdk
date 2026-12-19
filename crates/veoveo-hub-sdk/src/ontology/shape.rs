//! A vocabulary-only expanded SHACL Core node shape attached to a record
//! description pair. It declares class constraints on optional edges.
use super::{OntologyDescription, OntologyError, VocabularyIri};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use veoveo_types::{Check, Checked};

const MAX_PATHS: usize = 16;
const MAX_SHAPE_BYTES: usize = 8 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
enum NodeShapeType {
    #[serde(rename = "http://www.w3.org/ns/shacl#NodeShape")]
    NodeShape,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct VocabularyReference {
    #[serde(rename = "@id")]
    pub id: VocabularyIri,
}

/// An inverse path is a blank node containing one expanded `sh:inversePath`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct InversePath {
    #[serde(rename = "http://www.w3.org/ns/shacl#inversePath")]
    inverse: [VocabularyReference; 1],
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
#[serde(untagged)]
pub enum ShapePath {
    Direct(VocabularyReference),
    Inverse(InversePath),
}
impl ShapePath {
    pub fn direct(predicate: VocabularyIri) -> Self {
        Self::Direct(VocabularyReference { id: predicate })
    }
    pub fn inverse(predicate: VocabularyIri) -> Self {
        Self::Inverse(InversePath {
            inverse: [VocabularyReference { id: predicate }],
        })
    }
    pub fn predicate(&self) -> &VocabularyIri {
        match self {
            Self::Direct(reference) => &reference.id,
            Self::Inverse(path) => &path.inverse[0].id,
        }
    }
    pub fn is_inverse(&self) -> bool {
        matches!(self, Self::Inverse(_))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ShapeProperty {
    #[serde(rename = "http://www.w3.org/ns/shacl#path")]
    path: [ShapePath; 1],
    #[serde(rename = "http://www.w3.org/ns/shacl#class")]
    related_class: [VocabularyReference; 1],
}
impl ShapeProperty {
    pub fn new(path: ShapePath, related_class: VocabularyIri) -> Self {
        Self {
            path: [path],
            related_class: [VocabularyReference { id: related_class }],
        }
    }
    pub fn path(&self) -> &ShapePath {
        &self.path[0]
    }
    pub fn related_class(&self) -> &VocabularyIri {
        &self.related_class[0].id
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(rename = "OntologyShape")]
pub struct OntologyShapeDeclaration {
    #[serde(rename = "@type")]
    kind: [NodeShapeType; 1],
    #[serde(rename = "http://www.w3.org/ns/shacl#targetClass")]
    target_class: [VocabularyReference; 1],
    #[serde(
        rename = "http://www.w3.org/ns/shacl#property",
        default,
        skip_serializing_if = "Vec::is_empty"
    )]
    #[schemars(length(max = 16))]
    properties: Vec<ShapeProperty>,
}

/// The shape is checked when a host constructs it and when a client decodes it.
pub type OntologyShape = Checked<OntologyShapeDeclaration>;

pub fn ontology_shape(
    target_class: VocabularyIri,
    mut properties: Vec<ShapeProperty>,
) -> Result<OntologyShape, OntologyError> {
    properties.sort_by(|a, b| {
        a.path()
            .predicate()
            .cmp(b.path().predicate())
            .then(a.path().is_inverse().cmp(&b.path().is_inverse()))
    });
    OntologyShape::new(OntologyShapeDeclaration {
        kind: [NodeShapeType::NodeShape],
        target_class: [VocabularyReference { id: target_class }],
        properties,
    })
}

impl Check for OntologyShapeDeclaration {
    type Error = OntologyError;
    fn check(&self) -> Result<(), Self::Error> {
        if self.properties.len() > MAX_PATHS {
            return Err(OntologyError::InvalidShape);
        }
        let unique = self
            .properties
            .iter()
            .map(ShapeProperty::path)
            .collect::<BTreeSet<_>>();
        if unique.len() != self.properties.len()
            || serde_json::to_vec(self)
                .map_err(|_| OntologyError::InvalidShape)?
                .len()
                > MAX_SHAPE_BYTES
        {
            return Err(OntologyError::InvalidShape);
        }
        Ok(())
    }
}
impl OntologyShapeDeclaration {
    pub fn target_class(&self) -> &VocabularyIri {
        &self.target_class[0].id
    }
    pub fn properties(&self) -> &[ShapeProperty] {
        &self.properties
    }

    /// Every declared edge that is present must carry the explicit class. A
    /// shape establishes neither the presence of an edge nor access to it.
    pub fn check_description(
        &self,
        description: &OntologyDescription,
    ) -> Result<(), OntologyError> {
        if !description.types.contains(self.target_class()) {
            return Err(OntologyError::ShapeMismatch);
        }
        for property in self.properties() {
            let relations = if property.path().is_inverse() {
                &description.reverse
            } else {
                &description.direct
            };
            if relations
                .get(property.path().predicate())
                .is_some_and(|nodes| {
                    nodes
                        .iter()
                        .any(|node| !node.types.contains(property.related_class()))
                })
            {
                return Err(OntologyError::ShapeMismatch);
            }
        }
        Ok(())
    }
}
