//! Pushing the tree's renames, deletions and attributes into the vault ([`sync`],
//! [`settle_tree`], [`settle`]), with the vault's entry places kept between idle steps.

use super::commit::{
    align_file, ensure_dirs, ensure_hard_links, ensure_links, ensure_specials, parent_id, upload_new_files,
};
use super::dirty::Body;
use super::timing;
use super::tree::{Node, Tree, local_only};
use crate::{Fail, name};
use crymovault::crypto::{self};
use crymovault::{Attrs, Error, Id, Kind, UploadSession, Vault};
use std::collections::{HashMap, HashSet};

pub(super) struct Place {
    parent: Id,
    pub(super) name: String,
    pub(super) path: String,
    pub(super) kind: Kind,
}

/// The place of every entry the vault shows ([`index`]), kept between idle steps. Building it
/// costs time in proportion to the whole vault (one walk of its children index), and the idle
/// thread pushes deletions a bounded batch at a time: rebuilt every batch, a large vault would
/// hold the session for seconds per batch even for a couple of deletions. It is used only
/// while the vault's view is the one it was built from or brought up to date with: after a batch
/// that only deleted entries and took in no other writer's commit, the deleted entries are
/// dropped from it; anything else (a rename, an upload, maintenance, another device's change)
/// makes the next use rebuild it.
#[derive(Default)]
pub(crate) struct Places {
    pub(super) at: Option<crymovault::Revision>,
    pub(super) places: HashMap<Id, Place>,
    /// Times built (tests).
    pub(crate) builds: usize,
}

impl Places {
    /// The places of the vault's current view (rebuilt when it is not the one kept).
    fn current(&mut self, vault: &Vault) -> Result<&HashMap<Id, Place>, Fail> {
        let now = vault.revision();
        if self.at.as_ref() != Some(&now) {
            self.places = index(vault)?;
            self.at = Some(now);
            self.builds += 1;
        }
        Ok(&self.places)
    }

    /// After a batch on the view the places were current for: keeps them when the batch only
    /// deleted `gone` and the vault took in no other writer's commit meanwhile.
    fn settled(&mut self, vault: &Vault, renamed: bool, gone: impl IntoIterator<Item = Id>) {
        let now = vault.revision();
        match self.at.take() {
            Some(before) if !renamed && before.same_others(&now) => {
                for id in gone {
                    self.places.remove(&id);
                }
                self.at = Some(now);
            }
            _ => self.places.clear(),
        }
    }
}

/// Makes `vault` show `tree`: new directories, file contents, links, then renames, then the
/// entries this mount removed. Nothing else in the vault is deleted, and a directory is only
/// deleted once the vault shows it empty: entries that arrived from elsewhere stay. Safe to
/// repeat after a commit that stopped halfway: every step is journaled as it lands.
pub fn sync(vault: &mut Vault, tree: &mut Tree, streams: &mut HashMap<String, UploadSession>) -> Result<(), Fail> {
    ensure_dirs(vault, tree, None)?;
    let paths: Vec<String> = tree.nodes.keys().cloned().collect();
    upload_new_files(vault, tree, &paths)?;
    for path in &paths {
        if matches!(tree.nodes[path].body, Body::Dirty(_)) && !local_only(path, &tree.nodes[path]) {
            align_file(vault, tree, streams, path, true)?;
        }
    }
    ensure_links(vault, tree)?;
    ensure_specials(vault, tree)?;
    ensure_hard_links(vault, tree)?;
    settle_tree(vault, tree, &paths, None, &mut Places::default())
}

/// The renames, deletions and attributes of `paths` that the vault does not have yet. Run by
/// [`sync`] after every upload, and by the idle thread once the tree is quiet
/// ([`Session::settle_idle`]); attributes of a file whose content is not committed yet stay
/// pending (they must be newer than that content).
pub(super) fn settle_tree(
    vault: &mut Vault,
    tree: &mut Tree,
    paths: &[String],
    limit: Option<usize>,
    cache: &mut Places,
) -> Result<(), Fail> {
    let started = std::time::Instant::now();
    let places = cache.current(vault)?;
    let indexed_ms = started.elapsed().as_millis();
    // An upload may have taken over the entry of a removed name: that entry lives on.
    let desired: HashSet<Id> = tree.nodes.values().filter_map(|node| node.vault_id).collect();
    tree.removed.retain(|id| !desired.contains(id));
    // A temporary name nothing refers to is left over from a commit that was cut short.
    let queued: HashSet<Id> = tree.removed.iter().copied().collect();
    for (id, place) in places {
        if place.name.starts_with(TEMPORARY_PREFIX) && !desired.contains(id) && !queued.contains(id) {
            tree.removed.push(*id);
        }
    }
    let mut removed: Vec<(Id, &Place)> =
        tree.removed.iter().filter_map(|id| places.get(id).map(|place| (*id, place))).collect();
    // Deepest first, then by path (descending): the key is computed once per entry.
    removed.sort_by_cached_key(|(_, place)| {
        (std::cmp::Reverse(place.path.matches('/').count()), std::cmp::Reverse(place.path.clone()))
    });
    let mut renames = Vec::new();
    for path in paths {
        let Some(node) = tree.nodes.get(path) else { continue };
        let Some(id) = node.vault_id else { continue };
        let Some(place) = places.get(&id) else { continue };
        let parent_id = parent_id(tree, path)?;
        let name = name(path);
        if place.parent != parent_id || place.name != name {
            renames.push((id, parent_id, name.to_string()));
        }
    }
    // Hard links the vault has follow their renames too.
    for (alias, id) in &tree.link_ids {
        let Some(place) = places.get(id) else { continue };
        let parent_id = parent_id(tree, alias)?;
        let name = name(alias);
        if place.parent != parent_id || place.name != name {
            renames.push((*id, parent_id, name.to_string()));
        }
    }
    let removed: Vec<(Id, Kind)> = removed.into_iter().map(|(id, place)| (id, place.kind)).collect();
    let asked: Vec<Id> = removed.iter().map(|(id, _)| *id).collect();
    let renamed = !renames.is_empty();
    let later = settle(vault, renames, removed, limit)?;
    let left: HashSet<Id> = later.iter().map(|(id, _)| *id).collect();
    cache.settled(vault, renamed, asked.into_iter().filter(|id| !left.contains(id)));
    if timing() && limit.is_some() {
        eprintln!("timing: settle_places indexed={indexed_ms}ms total={}ms", started.elapsed().as_millis());
    }
    // In the idle thread attributes go through their own bounded step.
    if limit.is_none() {
        push_attrs(vault, tree, paths)?;
    }
    tree.removed = later.into_iter().map(|(id, _)| id).collect();
    Ok(())
}

/// The attributes set through the mount (chmod, utimes, chown, an explicit atime) that the
/// vault does not have yet, for the entry `id`.
fn pending_attrs(node: &Node, id: Id) -> Option<Attrs> {
    if !node.has_pending_attrs() {
        return None;
    }
    let attrs = upload_attrs(node);
    Some(Attrs { node: id, mode: attrs.mode, mtime_ns: attrs.mtime_ns, atime_ns: attrs.atime_ns, owner: attrs.owner })
}

/// The attributes a new file's upload carries, so the commit that gives it its content writes
/// them too and no attribute commit follows (commits in docs/MOUNT.md).
pub(super) fn upload_attrs(node: &Node) -> crymovault::UploadAttrs {
    crymovault::UploadAttrs {
        mode: node.set_mode,
        mtime_ns: node.set_mtime.map(|_| node.posix.mtime_ns.max(0) as u64),
        atime_ns: node.set_atime,
        owner: node.set_owner,
    }
}

/// Pushes the pending attributes of `paths` whose content is in the vault, in one call, right
/// after their content was committed, instead of leaving them all for the unmount as one
/// attribute change per file.
pub(super) fn push_attrs(vault: &mut Vault, tree: &mut Tree, paths: &[String]) -> Result<usize, Fail> {
    let mut attrs = Vec::new();
    let mut pushed = Vec::new();
    for path in paths {
        let Some(node) = tree.nodes.get(path) else { continue };
        if matches!(node.body, Body::Dirty(_)) {
            continue;
        }
        let Some(id) = node.vault_id else { continue };
        if let Some(pending) = pending_attrs(node, id) {
            attrs.push(pending);
            pushed.push(path);
        }
    }
    if attrs.is_empty() {
        return Ok(0);
    }
    vault.set_attrs(&attrs)?;
    for path in pushed {
        if let Some(node) = tree.nodes.get_mut(path) {
            node.clear_pending_attrs();
        }
    }
    Ok(attrs.len())
}

/// Renames and deletions that wait for each other. A rename onto a name held by an entry to
/// be removed replaces it in one commit (a file saved as "write a temporary file, rename it
/// over the old one"; a directory over an empty directory), so no view shows the name
/// missing. A directory is deleted only when the vault shows it empty, after the entries
/// moving out of it have moved. When nothing moves, one blocked entry is parked under a
/// temporary name to break the cycle. Entries that vanished elsewhere are skipped.
/// With `limit`, at most that many deletions this call; the rest (the shallowest) are returned
/// for a later one.
fn settle(
    vault: &mut Vault,
    mut pending: Vec<(Id, Id, String)>,
    mut removed: Vec<(Id, Kind)>,
    mut limit: Option<usize>,
) -> Result<Vec<(Id, Kind)>, Fail> {
    let mut later = Vec::new();
    // Entries parked under a temporary name: each at most once, as no second park can free
    // anything the first did not. A pass lands a rename, a removal, a park or a conflict
    // rename, each at most once per entry, so more passes than this is a bug, not a long
    // queue: a name held by an entry another writer added during the mount would otherwise
    // keep the loop parking the same entry forever, one vault commit per pass, with the
    // session held.
    let mut parked: HashSet<Id> = HashSet::new();
    let mut passes = 3 * (pending.len() + removed.len()) + 8;
    loop {
        let mut progress = false;
        let mut blocked = Vec::new();
        for (id, parent, name) in pending {
            match vault.rename(id, parent, &name) {
                Ok(()) | Err(Error::NotFound(_)) => progress = true,
                Err(Error::AlreadyExists(_)) => {
                    let holder = vault.list(parent)?.into_iter().find(|item| item.name == name);
                    let doomed = holder.as_ref().and_then(|item| removed.iter().position(|(id, _)| *id == item.id));
                    let (Some(holder), Some(index)) = (holder, doomed) else {
                        blocked.push((id, parent, name));
                        continue;
                    };
                    if holder.kind == Kind::Dir && !vault.list(holder.id)?.is_empty() {
                        // Entries still move out of it; try again after them.
                        blocked.push((id, parent, name));
                        continue;
                    }
                    let same_kind = (holder.kind == Kind::Dir) == (vault.stat(id)?.kind == Kind::Dir);
                    if same_kind {
                        // One commit: no view shows the name missing.
                        vault.replace(id, parent, &name)?;
                    } else {
                        // A file cannot replace a directory (or the reverse): delete, then move.
                        match vault.remove(holder.id) {
                            Ok(()) | Err(Error::NotFound(_)) => {}
                            Err(error) => return Err(error.into()),
                        }
                        vault.rename(id, parent, &name)?;
                    }
                    removed.remove(index);
                    progress = true;
                }
                Err(error) => return Err(error.into()),
            }
        }
        pending = blocked;
        // Deepest first (as `sync` sorts them): a directory goes only when everything the
        // vault shows in it goes too, so entries added elsewhere keep it. All of it is one
        // removal in budgeted commits, not a commit per entry.
        passes = passes.checked_sub(1).ok_or(Fail::Bad("renames and deletions did not settle"))?;
        let mut kept = Vec::new();
        let mut going: HashSet<Id> = HashSet::new();
        let mut order = Vec::new();
        for (id, kind) in removed {
            if limit.is_some_and(|limit| order.len() >= limit) {
                // Everything below what is left was in this batch or an earlier one.
                later.push((id, kind));
                continue;
            }
            if kind == Kind::Dir {
                match vault.list(id) {
                    Ok(items) if !items.iter().all(|item| going.contains(&item.id)) => {
                        kept.push((id, kind));
                        continue;
                    }
                    Ok(_) => {}
                    Err(Error::NotFound(_)) => {
                        progress = true;
                        continue;
                    }
                    Err(error) => return Err(error.into()),
                }
            }
            going.insert(id);
            order.push(id);
        }
        if !order.is_empty() {
            if let Some(limit) = &mut limit {
                *limit -= order.len();
            }
            // The shallowest first: removing a directory takes what is in it along.
            order.reverse();
            vault.remove_many(&order)?;
            progress = true;
        }
        removed = kept;
        if pending.is_empty() {
            // Directories still holding entries from elsewhere are not deleted.
            return Ok(later);
        }
        if !progress {
            let (id, parent, name) = pending[0].clone();
            let holder = vault.list(parent)?.into_iter().find(|item| item.name == name);
            let doomed = holder.as_ref().is_some_and(|item| removed.iter().any(|(id, _)| *id == item.id));
            match holder {
                Some(holder) if !doomed => {
                    // Another writer put an entry of its own under the name while this
                    // mount's tree used it. As the merge at mount time does, the other entry
                    // gets a conflict name and this mount's entry keeps the name.
                    let conflict = vault_conflict_name(vault, parent, &name)?;
                    match vault.rename(holder.id, parent, &conflict) {
                        Ok(()) | Err(Error::NotFound(_)) => {}
                        Err(error) => return Err(error.into()),
                    }
                }
                _ if parked.insert(id) => {
                    vault.rename(id, parent, &temporary_name())?;
                }
                _ => return Err(Fail::Bad("renames and deletions did not settle")),
            }
        }
    }
}

/// `<name> (conflict xxxx)`, free in the vault directory `parent`, for an entry another
/// writer put under a name this mount's entry moves to ([`settle`]).
fn vault_conflict_name(vault: &Vault, parent: Id, name: &str) -> Result<String, Fail> {
    let taken: HashSet<String> = vault.list(parent)?.into_iter().map(|item| item.name).collect();
    loop {
        let suffix: [u8; 2] = crypto::random_array();
        let candidate = format!("{name} (conflict {:02x}{:02x})", suffix[0], suffix[1]);
        if !taken.contains(&candidate) {
            return Ok(candidate);
        }
    }
}

const TEMPORARY_PREFIX: &str = ".crymomount-";

/// A name no program picks, for an entry on its way to a name that is not free yet.
pub(super) fn temporary_name() -> String {
    let suffix: [u8; 8] = crypto::random_array();
    format!("{TEMPORARY_PREFIX}{}", suffix.iter().map(|byte| format!("{byte:02x}")).collect::<String>())
}

fn index(vault: &Vault) -> Result<HashMap<Id, Place>, Fail> {
    // One walk of the vault's children index ([`Vault::places`]), not a listing per directory.
    Ok(vault
        .places()?
        .into_iter()
        .map(|place| (place.id, Place { parent: place.parent, name: place.name, path: place.path, kind: place.kind }))
        .collect())
}
