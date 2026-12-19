//! Parsed ASN.1 tree: an arena of nodes in preorder.

use crate::tag::{NodeFamily, Tag};
use std::ops::Range;

pub type NodeId = usize;

#[derive(Debug, Clone)]
pub struct Node {
    pub tag: Tag,
    pub tag_bytes: Range<usize>,
    pub start: usize,
    pub content_start: usize,
    pub content_end: usize,
    pub end: usize,
    pub indefinite: bool,
    pub encapsulated: bool,
    pub parent: Option<NodeId>,
    pub children: Vec<NodeId>,
    pub depth: u16,
    pub error: Option<String>,
    /// Declared length exceeds the bytes available.
    pub truncated: bool,
}

impl Node {
    pub fn header_len(&self) -> usize {
        self.content_start - self.start
    }
    pub fn content_len(&self) -> usize {
        self.content_end - self.content_start
    }
    pub fn len(&self) -> usize {
        self.end - self.start
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    pub fn family(&self) -> NodeFamily {
        if self.error.is_some() {
            NodeFamily::Malformed
        } else if self.encapsulated {
            NodeFamily::Encapsulated
        } else {
            self.tag.family()
        }
    }
}

/// Root index followed by child indices.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct NodePath(pub Vec<usize>);

#[derive(Debug, Clone)]
pub struct Tree {
    pub nodes: Vec<Node>,
    pub roots: Vec<NodeId>,
    pub trailing_padding: usize,
}

impl Tree {
    pub fn node(&self, id: NodeId) -> &Node {
        &self.nodes[id]
    }

    pub fn count(&self) -> usize {
        self.nodes.len()
    }

    /// Nodes are stored in preorder, so this is the arena order.
    pub fn preorder(&self) -> impl Iterator<Item = NodeId> + '_ {
        0..self.nodes.len()
    }

    /// The deepest node with `start <= offset < end`.
    pub fn node_at(&self, offset: usize) -> Option<NodeId> {
        let mut level: &[NodeId] = &self.roots;
        let mut found = None;
        loop {
            let i = level.partition_point(|&id| self.nodes[id].start <= offset);
            if i == 0 {
                return found;
            }
            let id = level[i - 1];
            if offset >= self.nodes[id].end {
                return found;
            }
            found = Some(id);
            level = &self.nodes[id].children;
        }
    }

    pub fn path_of(&self, id: NodeId) -> NodePath {
        let mut path = Vec::new();
        let mut cur = id;
        loop {
            let siblings = match self.nodes[cur].parent {
                Some(p) => &self.nodes[p].children,
                None => &self.roots,
            };
            path.push(siblings.binary_search(&cur).unwrap_or(0));
            match self.nodes[cur].parent {
                Some(p) => cur = p,
                None => break,
            }
        }
        path.reverse();
        NodePath(path)
    }

    pub fn by_path(&self, path: &NodePath) -> Option<NodeId> {
        let (first, rest) = path.0.split_first()?;
        let mut id = *self.roots.get(*first)?;
        for &i in rest {
            id = *self.nodes[id].children.get(i)?;
        }
        Some(id)
    }

    pub fn next_sibling(&self, id: NodeId) -> Option<NodeId> {
        let siblings = match self.nodes[id].parent {
            Some(p) => &self.nodes[p].children,
            None => &self.roots,
        };
        let i = siblings.binary_search(&id).ok()?;
        siblings.get(i + 1).copied()
    }

    /// Parent chain, nearest first.
    pub fn ancestors(&self, id: NodeId) -> impl Iterator<Item = NodeId> + '_ {
        std::iter::successors(self.nodes[id].parent, move |&p| self.nodes[p].parent)
    }
}
