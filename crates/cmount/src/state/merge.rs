//! Laying a snapshot over the vault as it is now, when a mount starts ([`merge`]).

use super::dirty::Body;
use super::tree::Tree;
use crate::{name, parent};
use crymovault::Id;
use crymovault::crypto::{self};
use std::collections::{HashMap, HashSet};

/// `<path> (conflict xxxx)`, free in `tree`.
fn conflict_name(tree: &Tree, path: &str) -> String {
    loop {
        let suffix: [u8; 2] = crypto::random_array();
        let candidate = format!("{path} (conflict {:02x}{:02x})", suffix[0], suffix[1]);
        if !tree.nodes.contains_key(&candidate) {
            return candidate;
        }
    }
}

/// Lays a snapshot (this mount's tree and pending changes) over the vault as it is now. The
/// snapshot wins for the entries it knows; entries the vault gained from elsewhere are placed
/// at their vault path, following a parent this mount moved; a name both want goes to the
/// snapshot's entry when both are directories (they merge), otherwise the file or link gets a
/// conflict name. An entry this mount changed that the vault no longer has keeps its bytes as
/// a new file under `<name>.recovered-edits` (the unchanged part of its content is gone).
pub(super) fn merge(mut snap: Tree, vault: Tree) -> Tree {
    let vault_by_id: HashMap<Id, &String> =
        vault.nodes.iter().filter_map(|(path, node)| node.vault_id.map(|id| (id, path))).collect();
    let snap_by_id: HashMap<Id, String> =
        snap.nodes.iter().filter_map(|(path, node)| node.vault_id.map(|id| (id, path.clone()))).collect();
    let removed: HashSet<Id> = snap.removed.iter().copied().collect();

    let mut vanished = Vec::new();
    for (path, node) in snap.nodes.iter_mut() {
        let Some(id) = node.vault_id else { continue };
        match vault_by_id.get(&id).and_then(|path| vault.nodes.get(*path)) {
            Some(current) => {
                node.incomplete = current.incomplete;
                if node.set_mode.is_none() {
                    node.mode = current.mode;
                }
                if !matches!(node.body, Body::Dirty(_)) {
                    node.body = current.body.clone();
                    if node.set_mtime.is_none() {
                        node.mtime = current.mtime;
                    }
                }
            }
            None => vanished.push(path.clone()),
        }
    }
    // Hard links made elsewhere while the mount was down: names of holders the snapshot has.
    for (alias, target) in &vault.links {
        if snap.links.contains_key(alias) || snap.nodes.contains_key(alias) {
            continue;
        }
        let Some(holder) = vault.nodes.get(target).and_then(|node| node.vault_id) else { continue };
        if let Some(path) = snap_by_id.get(&holder) {
            snap.links.insert(alias.clone(), path.clone());
            if let Some(id) = vault.link_ids.get(alias) {
                snap.link_ids.insert(alias.clone(), *id);
            }
        }
    }
    // Deepest first: a directory stays only for children that stay.
    vanished.sort_by(|a, b| b.matches('/').count().cmp(&a.matches('/').count()).then(b.cmp(a)));
    for path in vanished {
        let Some(mut node) = snap.nodes.remove(&path) else { continue };
        node.vault_id = None;
        match node.body {
            Body::Dirty(ref mut dirty) if dirty.pending() > 0 => {
                dirty.base = None;
                dirty.keep = 0;
                dirty.landing = None;
                let mut recovered = format!("{path}.recovered-edits");
                while snap.nodes.contains_key(&recovered) {
                    recovered.push('~');
                }
                snap.nodes.insert(recovered, node);
            }
            Body::Dir if snap.has_children(&path) => {
                snap.nodes.insert(path, node);
            }
            _ => {}
        }
    }

    let mut placed: HashMap<String, String> = vault
        .nodes
        .iter()
        .filter_map(|(path, node)| {
            node.vault_id.and_then(|id| snap_by_id.get(&id)).map(|at| (path.clone(), at.clone()))
        })
        .collect();
    let mut by_depth: Vec<&String> = vault.nodes.keys().collect();
    by_depth.sort_by(|a, b| a.matches('/').count().cmp(&b.matches('/').count()).then(a.cmp(b)));
    for vault_path in by_depth {
        let current = &vault.nodes[vault_path];
        let Some(id) = current.vault_id else { continue };
        if snap_by_id.contains_key(&id) {
            continue;
        }
        let vault_parent = parent(vault_path);
        let parent_final = if vault_parent.is_empty() {
            String::new()
        } else {
            placed.get(vault_parent).cloned().unwrap_or_else(|| vault_parent.to_string())
        };
        let final_path = if parent_final.is_empty() {
            name(vault_path).to_string()
        } else {
            format!("{parent_final}/{}", name(vault_path))
        };
        placed.insert(vault_path.clone(), final_path.clone());
        if removed.contains(&id) {
            continue;
        }
        // A directory this mount removed holds an entry from elsewhere: it stays.
        if !parent_final.is_empty()
            && !snap.nodes.contains_key(&parent_final)
            && let Some(parent_node) = vault.nodes.get(vault_parent)
        {
            snap.removed.retain(|gone| Some(*gone) != parent_node.vault_id);
            snap.nodes.insert(parent_final.clone(), parent_node.clone());
        }
        let target = match snap.nodes.get(&final_path) {
            None => final_path,
            Some(ours) if ours.is_dir && current.is_dir => {
                if ours.vault_id.is_none()
                    && let Some(node) = snap.nodes.get_mut(&final_path)
                {
                    node.vault_id = Some(id);
                }
                placed.insert(vault_path.clone(), final_path);
                continue;
            }
            Some(_) if !current.is_dir => conflict_name(&snap, &final_path),
            Some(_) => {
                let moved = conflict_name(&snap, &final_path);
                if let Some(ours) = snap.nodes.remove(&final_path) {
                    snap.nodes.insert(moved, ours);
                }
                final_path
            }
        };
        placed.insert(vault_path.clone(), target.clone());
        let mut node = current.clone();
        node.posix.fileid = 0;
        snap.nodes.insert(target, node);
    }
    snap.reindex();
    snap
}
