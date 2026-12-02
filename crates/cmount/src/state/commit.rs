//! Committing file contents into the vault: packed uploads of new and small files, streamed
//! uploads and edits of one file at a time ([`align_file`]), and recovery after a crash.

#[cfg(test)]
use super::CRASH_AFTER_EDIT;
use super::data::DataFile;
use super::dirty::{Body, Dirty, Landing};
use super::journal::Op;
use super::settle::{temporary_name, upload_attrs};
use super::tree::{Node, Special, Tree, local_only, read_dirty};
use super::{COMMIT_BYTES, REBASE_ATTEMPTS, SMALL_REWRITE, timing};
use crate::{Fail, name, parent};
use crymovault::{DirParent, Error, Id, Kind, Splice, Upload, UploadSession, Vault, Versions};
use std::collections::{HashMap, HashSet};

/// Files and bytes per packed upload ([`Vault::put_files_at`]); also the files one idle tick
/// commits at most, a bound on how long it holds the session (a tick that holds it for too
/// long makes the NFS client declare the server dead).
pub(super) const BATCH_FILES: usize = 200;

const BATCH_BYTES: u64 = 16 << 20;

/// Uploads together, across directories and packed into shared blocks: the new files among
/// `paths` (whole in memory, no hole), and the changed files up to [`SMALL_REWRITE`] whose
/// name in the vault is still theirs (rewritten whole; an edit would make a block per file).
/// Everything else is left to [`align_file`]. Each batch is journaled (and synced) as it lands.
pub(super) fn upload_new_files(vault: &mut Vault, tree: &mut Tree, paths: &[String]) -> Result<(), Fail> {
    let mut files: Vec<(String, u64)> = Vec::new();
    for path in paths {
        let Some(node) = tree.nodes.get(path) else { continue };
        if node.incomplete || local_only(path, node) {
            continue;
        }
        let Body::Dirty(dirty) = &node.body else { continue };
        if dirty.has_hole() || dirty.stream_ticket.is_some() {
            continue;
        }
        match (node.vault_id, &dirty.base) {
            // A new file of at least a block, or one already streaming, goes on its own.
            (None, None) if dirty.streamed == 0 && dirty.len < COMMIT_BYTES => files.push((path.clone(), dirty.len)),
            (Some(id), Some(base)) if dirty.len <= SMALL_REWRITE && dirty.landing.is_none() => {
                // Only when the vault still shows this entry under this name: `put_files`
                // replaces by name, and a renamed file would hit the wrong entry.
                if let Ok(found) = vault.resolve(path)
                    && found == id
                    && vault.content_version(id)? == base.version
                {
                    files.push((path.clone(), dirty.len));
                }
            }
            _ => {}
        }
    }
    let mut start = 0;
    while start < files.len() {
        let mut end = start;
        let mut bytes = 0u64;
        while end < files.len() && end - start < BATCH_FILES && (end == start || bytes + files[end].1 <= BATCH_BYTES) {
            bytes += files[end].1;
            end += 1;
        }
        upload_batch(vault, tree, &files[start..end])?;
        start = end;
    }
    Ok(())
}

/// The whole content of a changed or new file, for a packed upload.
fn whole(vault: &Vault, cache: Option<&DataFile>, node: &Node, dirty: &Dirty, len: u64) -> Result<Vec<u8>, Fail> {
    if dirty.base.is_some() {
        read_dirty(vault, cache, node.vault_id, dirty, 0, len)
    } else {
        dirty.bytes(cache, 0, len)
    }
}

fn upload_batch(vault: &mut Vault, tree: &mut Tree, files: &[(String, u64)]) -> Result<(), Fail> {
    for (path, _) in files {
        let node = &tree.nodes[path];
        let Body::Dirty(dirty) = &node.body else { continue };
        let target = node.vault_id.zip(dirty.base.as_ref().map(|base| &base.version));
        let parent = parent_id(tree, path)?;
        let upload_name = if target.is_none() {
            match vault.resolve(path) {
                Ok(_) => temporary_name(),
                Err(Error::NotFound(_)) => name(path).to_string(),
                Err(error) => return Err(error.into()),
            }
        } else {
            name(path).to_string()
        };
        let ticket = vault.plan_upload(parent, &upload_name, target)?;
        let Body::Dirty(dirty) = &mut tree.nodes.get_mut(path).expect("selected node").body else { unreachable!() };
        dirty.batch = Some(Box::new(ticket));
        tree.pending_batch.push(path.clone());
    }
    finish_batch(vault, tree)
}

#[cfg(test)]
thread_local! { pub(crate) static CUT_BEFORE_BATCH_SYNC: std::cell::Cell<bool> = const { std::cell::Cell::new(false) }; }

/// This list stays armed across errors, including an uncertain local journal sync. No later
/// change may overtake it. On restart it is reconstructed from the authenticated dirty nodes.
pub(super) fn finish_batch(vault: &mut Vault, tree: &mut Tree) -> Result<(), Fail> {
    if tree.pending_batch.is_empty() {
        return Ok(());
    }
    let paths = tree.pending_batch.clone();
    for path in &paths {
        if let Body::Dirty(dirty) = &mut tree.nodes.get_mut(path).expect("pending node").body
            && let Some(ticket) = &mut dirty.batch
        {
            **ticket = vault.retry_upload(ticket)?;
        }
        tree.log_commit(path)?;
    }
    tree.sync_journal()?;
    let mut uploads = Vec::new();
    let mut settled = Vec::new();
    for path in &paths {
        let node = &tree.nodes[path];
        let Body::Dirty(dirty) = &node.body else { continue };
        let ticket = dirty.batch.as_deref().ok_or(Fail::Bad("missing upload ticket"))?;
        if let Some(owner) = vault.uploaded(ticket)? {
            settled.push((path.clone(), owner));
            continue;
        }
        let bytes = whole(vault, tree.cache(), node, dirty, dirty.len)?;
        uploads.push((
            ticket.clone(),
            Upload {
                thumbnail: None,
                attrs: upload_attrs(node),
                name: ticket.name().into(),
                size: dirty.len,
                reader: Box::new(std::io::Cursor::new(bytes)),
            },
        ));
        settled.push((path.clone(), ticket.owner()));
    }
    vault.put_planned(uploads)?;
    for (path, owner) in settled {
        let node = tree.nodes.get_mut(&path).expect("pending node");
        node.vault_id.get_or_insert(owner);
        node.body = Body::Clean { size: node.size() };
        node.clear_pending_attrs();
        tree.log_commit(&path)?;
    }
    #[cfg(test)]
    if CUT_BEFORE_BATCH_SYNC.with(|cut| cut.replace(false)) {
        return Err(Fail::Bad("simulated crash before syncing confirmation"));
    }
    tree.sync_journal()?;
    tree.pending_batch.clear();
    Ok(())
}

/// Creates in the vault the hard links the tree has and the vault does not: an
/// alias entry of the holder's. A name the vault still shows for another entry gets a
/// temporary name first; the rename pass moves it over.
pub(super) fn ensure_hard_links(vault: &mut Vault, tree: &mut Tree) -> Result<(), Fail> {
    let aliases: Vec<(String, String)> = tree
        .links
        .iter()
        .filter(|(alias, _)| !tree.link_ids.contains_key(*alias))
        .map(|(a, t)| (a.clone(), t.clone()))
        .collect();
    for (alias, target) in aliases {
        let Some(holder) = tree.nodes.get(&target).and_then(|node| node.vault_id) else {
            return Err(Fail::Bad("a hard link's target is not in the vault yet"));
        };
        let parent = parent_id(tree, &alias)?;
        let held = match vault.resolve(&alias) {
            Ok(_) => true,
            Err(Error::NotFound(_)) => false,
            Err(error) => return Err(error.into()),
        };
        let id = if held {
            vault.link(holder, parent, &temporary_name())?
        } else {
            match vault.link(holder, parent, name(&alias)) {
                Err(Error::AlreadyExists(_)) => vault.link(holder, parent, &temporary_name())?,
                other => other?,
            }
        };
        tree.link_ids.insert(alias.clone(), id);
        tree.log(&Op::LinkId { alias, id })?;
    }
    Ok(())
}

/// Creates the special files (fifo, socket, devices) that are only in the tree.
pub(super) fn ensure_specials(vault: &mut Vault, tree: &mut Tree) -> Result<(), Fail> {
    let specials: Vec<(String, Special, u64)> = tree
        .nodes
        .iter()
        .filter_map(|(path, node)| match (&node.body, node.vault_id) {
            (Body::Special(kind), None) if !local_only(path, node) => Some((path.clone(), *kind, node.posix.rdev)),
            _ => None,
        })
        .collect();
    for (path, special, rdev) in specials {
        let kind = match special {
            Special::Fifo => Kind::Fifo,
            Special::Socket => Kind::Socket,
            Special::Block => Kind::Block,
            Special::Char => Kind::Char,
        };
        let parent = parent_id(tree, &path)?;
        let id = match vault.mknod(parent, name(&path), kind, rdev) {
            Ok(id) => id,
            Err(Error::AlreadyExists(_)) => vault.mknod(parent, &temporary_name(), kind, rdev)?,
            Err(error) => return Err(error.into()),
        };
        tree.nodes.get_mut(&path).ok_or(Fail::Bad("special file disappeared"))?.vault_id = Some(id);
        tree.log_commit(&path)?;
    }
    Ok(())
}

/// Creates the symlinks that are only in the tree. A name the vault still shows for another
/// entry gets a temporary name first; the rename pass then moves it over that entry.
pub(super) fn ensure_links(vault: &mut Vault, tree: &mut Tree) -> Result<(), Fail> {
    let links: Vec<(String, String)> = tree
        .nodes
        .iter()
        .filter_map(|(path, node)| match (&node.body, node.vault_id) {
            (Body::Link(target), None) => Some((path.clone(), target.clone())),
            _ => None,
        })
        .collect();
    for (path, target) in links {
        let parent = parent_id(tree, &path)?;
        let id = match vault.symlink(parent, name(&path), &target) {
            Ok(id) => id,
            Err(Error::AlreadyExists(_)) => vault.symlink(parent, &temporary_name(), &target)?,
            Err(error) => return Err(error.into()),
        };
        tree.nodes.get_mut(&path).ok_or(Fail::Bad("symlink disappeared"))?.vault_id = Some(id);
        tree.log_commit(&path)?;
    }
    Ok(())
}

/// Commits the pending changes of one file, a block of new bytes at a time. `finish` commits
/// everything, holes as zeros; otherwise only full blocks below the first hole go, and the rest
/// stays pending. Returns whether anything was written. Three ways, by what the file is:
/// a new file is uploaded (streamed when a block or more); a file truncated to nothing and
/// written again is replaced on its own entry by name, streamed the same way (an overwrite);
/// any other change is an edit of the changed bytes only.
///
/// Before an edit or an overwrite's last commit the journal records the version it will
/// produce ([`Landing`]) and is synced; after each step it records the file's new state
/// ([`Op::Commit`]). A crash between the vault write and that record is recognised on the next
/// mount by the version, so the same bytes are neither lost nor written twice.
pub(super) fn align_file(
    vault: &mut Vault,
    tree: &mut Tree,
    streams: &mut HashMap<String, UploadSession>,
    path: &str,
    finish: bool,
) -> Result<bool, Fail> {
    let result = align_file_inner(vault, tree, streams, path, finish);
    if result.is_err()
        && tree
            .nodes
            .get(path)
            .is_some_and(|node| matches!(&node.body, Body::Dirty(dirty) if dirty.stream_ticket.is_some()))
    {
        streams.remove(path);
        tree.stranded_streams.push(path.to_string());
    }
    result
}

fn align_file_inner(
    vault: &mut Vault,
    tree: &mut Tree,
    streams: &mut HashMap<String, UploadSession>,
    path: &str,
    finish: bool,
) -> Result<bool, Fail> {
    if tree.nodes.get(path).is_some_and(|node| local_only(path, node)) {
        return Ok(false);
    }
    let mut progress = false;
    let mut rebased = 0;
    loop {
        let mut assigned = None;
        let node = tree.nodes.get(path).ok_or(Fail::Os(rustix::io::Errno::NOENT))?;
        if node.is_dir {
            return Ok(progress);
        }
        if node.incomplete {
            return Err(Fail::Os(rustix::io::Errno::IO));
        }
        let Body::Dirty(dirty) = &node.body else {
            return Ok(progress);
        };
        if dirty.stream_ticket.is_some() && !streams.contains_key(path) {
            recover_stream(vault, tree, path)?;
            continue;
        }
        // Owned for this step: the journal writes below need the tree mutably.
        let dirty = dirty.clone();
        let vault_id = node.vault_id;
        // A whole-file overwrite (truncated to nothing, then written again, as `cp` and Finder
        // do) is not an edit: the new content goes like a new file's, onto the same entry by
        // its name, a block at a time into one stream and visible with one commit (overwriting
        // and editing part of a file are different things: editing block by block would
        // re-upload the whole file anyway and show half-written versions). Only while the
        // vault still shows the entry under this name; otherwise it stays an edit.
        let replacing: Option<(Id, Versions)> = match (vault_id, &dirty.base) {
            (Some(id), Some(base)) if dirty.keep == 0 && matches!(vault.resolve(path), Ok(found) if found == id) => {
                let current = vault.content_version(id)?;
                let landed = current != base.version && dirty.landing.as_ref().is_some_and(|l| l.version == current);
                if landed { None } else { Some((id, current)) }
            }
            _ => None,
        };
        let body = match (vault_id, &dirty.base) {
            (Some(id), Some(base)) if replacing.is_none() => {
                let current = match vault.content_version(id) {
                    Ok(version) => version,
                    Err(Error::NotFound(_)) => {
                        return Err(Fail::Bad("the file was deleted in the vault while it had unsaved changes"));
                    }
                    Err(error) => return Err(error.into()),
                };
                if current != base.version {
                    // Either this mount's last write landed and its journal record did not
                    // follow, or the file was edited elsewhere.
                    if let Some(landing) = &dirty.landing
                        && landing.version == current
                    {
                        dirty.after(landing.cut, current, base.size)
                    } else {
                        if rebased == REBASE_ATTEMPTS {
                            return Err(Fail::Bad("the file keeps changing in the vault"));
                        }
                        rebased += 1;
                        let size = vault.stat(id)?.size;
                        let mut moved = dirty.clone();
                        moved.rebase(current, size);
                        Body::Dirty(moved)
                    }
                } else {
                    let Some(cut) = dirty.cut_for(COMMIT_BYTES, finish) else {
                        return Ok(progress);
                    };
                    let plan = dirty.plan(tree.cache(), base.size, cut)?;
                    if plan.is_empty() {
                        dirty.after(cut, current, base.size)
                    } else {
                        let next = vault.next_version(&current)?;
                        let mut armed = dirty.clone();
                        armed.landing = Some(Landing { version: next.clone(), cut });
                        let after = armed.after(cut, next, base.size);
                        set_body(tree, path, Body::Dirty(armed))?;
                        // The version this edit will produce is durable before the edit, so a
                        // crash after it is recognised as this mount's own (`recover`).
                        tree.log_commit(path)?;
                        tree.sync_journal()?;
                        let splices: Vec<Splice> =
                            plan.iter().map(|(start, end, data)| Splice::bytes(*start, *end, data)).collect();
                        let edit_started = std::time::Instant::now();
                        vault.edit(id, &current, splices)?;
                        if timing() {
                            eprintln!(
                                "timing: edit {}ms for {} bytes",
                                edit_started.elapsed().as_millis(),
                                plan.iter().map(|p| p.2.len()).sum::<usize>()
                            );
                        }
                        #[cfg(test)]
                        if CRASH_AFTER_EDIT.swap(false, std::sync::atomic::Ordering::Relaxed) {
                            return Err(Fail::Bad("simulated crash after the edit"));
                        }
                        progress = true;
                        after
                    }
                }
            }
            (None, _) | (Some(_), Some(_)) => {
                let Some(cut) = dirty.cut_for(COMMIT_BYTES, finish) else {
                    return Ok(progress);
                };
                // A stream whose bytes were changed under it (`streamed` fell back to 0) is
                // given up; the file goes whole through a new one.
                if let Some(stream) = streams.get(path)
                    && stream.written() != dirty.streamed
                {
                    let stream = streams.remove(path).expect("checked");
                    stream.cancel(vault)?;
                    recover_stream(vault, tree, path)?;
                    continue;
                }
                // The bytes are on disk before anything goes to the vault, so a crash
                // retries them (an edit's are, with its landing version, further down): the
                // data file and the journal hold them, no snapshot needed (a snapshot per
                // block would rewrite the whole tree for every block of a large file).
                tree.sync_journal()?;
                // A new local node never replaces an existing named entry.
                let held = replacing.is_none()
                    && match vault.resolve(path) {
                        Ok(_) => true,
                        Err(Error::NotFound(_)) => false,
                        Err(error) => return Err(error.into()),
                    };
                let streamed = dirty.streamed;
                let end = cut.min(streamed.saturating_add(COMMIT_BYTES));
                let bytes = dirty.bytes(tree.cache(), streamed, end)?;
                if !streams.contains_key(path) {
                    let parent = parent_id(tree, path)?;
                    let name = if held { temporary_name() } else { name(path).to_string() };
                    let ticket = vault.plan_upload(parent, &name, replacing.as_ref().map(|(id, v)| (*id, v)))?;
                    let mut armed = dirty.clone();
                    armed.stream_ticket = Some(Box::new(ticket.clone()));
                    set_body(tree, path, Body::Dirty(armed))?;
                    tree.log_commit(path)?;
                    tree.sync_journal()?;
                    let stream = vault.begin_planned_stream(&ticket, dirty.len)?;
                    streams.insert(path.to_string(), stream);
                }
                let stream = streams.get_mut(path).expect("inserted");
                if let Err(error) = stream.write(vault, &bytes) {
                    if let Some(stream) = streams.remove(path) {
                        let _ = stream.cancel(vault);
                    }
                    set_streamed(tree, path, 0)?;
                    return Err(error.into());
                }
                set_streamed(tree, path, end)?;
                progress = true;
                if end < cut || !finish {
                    // How far the stream got means nothing after a crash (the stream is
                    // gone with the process): no snapshot for it.
                    continue;
                }
                let node = tree.nodes.get_mut(path).expect("streaming node");
                if let Body::Dirty(dirty) = &mut node.body {
                    dirty.finish_cut = Some(cut);
                }
                tree.log_commit(path)?;
                tree.sync_journal()?;
                let stream = streams.remove(path).expect("inserted");
                let id = match stream.finish(vault) {
                    Ok(id) => id,
                    Err(error) => {
                        set_streamed(tree, path, 0)?;
                        return Err(error.into());
                    }
                };
                let version = vault.content_version(id)?;
                assigned = Some(id);
                let node = tree.nodes.get(path).ok_or(Fail::Os(rustix::io::Errno::NOENT))?;
                let Body::Dirty(dirty) = &node.body else { return Err(Fail::Bad("node changed under a stream")) };
                dirty.after(cut, version, cut)
            }
            (Some(_), None) => return Err(Fail::Bad("a vault file has no base version")),
        };
        let node = tree.nodes.get_mut(path).ok_or(Fail::Os(rustix::io::Errno::NOENT))?;
        if assigned.is_some() {
            node.vault_id = assigned;
        }
        node.body = body;
        tree.log_commit(path)?;
    }
}

/// An interrupted stream has every byte in the data file. Only its own registration
/// is cancelled. A finished stream consumes exactly the prefix saved before finish.
pub(super) fn recover_stream(vault: &mut Vault, tree: &mut Tree, path: &str) -> Result<(), Fail> {
    let node = tree.nodes.get_mut(path).expect("streaming node");
    let Body::Dirty(dirty) = &mut node.body else { return Ok(()) };
    let Some(ticket) = dirty.stream_ticket.as_ref() else { return Ok(()) };
    if let Some(cut) = dirty.finish_cut
        && let Some(id) = vault.uploaded(ticket)?
    {
        node.vault_id = Some(id);
        node.body = dirty.after(cut, vault.content_version(id)?, cut);
    } else {
        vault.cancel_upload(ticket)?;
        dirty.stream_ticket = None;
        dirty.finish_cut = None;
        dirty.streamed = 0;
    }
    tree.log_commit(path)?;
    tree.sync_journal()
}

/// Marks how far a new file's bytes went into its stream.
fn set_streamed(tree: &mut Tree, path: &str, streamed: u64) -> Result<(), Fail> {
    let node = tree.nodes.get_mut(path).ok_or(Fail::Os(rustix::io::Errno::NOENT))?;
    if let Body::Dirty(dirty) = &mut node.body {
        dirty.streamed = streamed;
    }
    Ok(())
}

fn set_body(tree: &mut Tree, path: &str, body: Body) -> Result<(), Fail> {
    tree.nodes.get_mut(path).ok_or(Fail::Os(rustix::io::Errno::NOENT))?.body = body;
    Ok(())
}

/// Settles commits that were in flight when the last mount process died: one whose version
/// the vault now shows landed; otherwise the pending changes stand as they were.
pub(super) fn recover(vault: &Vault, tree: &mut Tree) -> Result<bool, Fail> {
    let mut changed = false;
    let paths: Vec<String> = tree.nodes.keys().cloned().collect();
    for path in paths {
        let node = tree.nodes.get(&path).ok_or(Fail::Bad("node disappeared"))?;
        let Body::Dirty(dirty) = &node.body else { continue };
        let Some(landing) = &dirty.landing else { continue };
        let body = match (node.vault_id, &dirty.base) {
            (Some(id), Some(base)) if vault.content_version(id)? == landing.version => {
                dirty.after(landing.cut, landing.version.clone(), base.size)
            }
            _ => {
                let mut settled = dirty.clone();
                settled.landing = None;
                Body::Dirty(settled)
            }
        };
        set_body(tree, &path, body)?;
        changed = true;
    }
    Ok(changed)
}

/// Creates in the vault the directories the tree has and the vault does not: with `scope`,
/// only the ancestors of those paths (what one commit needs: creating a whole copied tree's
/// directories at the first file's commit would hold the session for too long), else all of
/// them. Level by level, each level in as few commits as possible.
pub(super) fn ensure_dirs(vault: &mut Vault, tree: &mut Tree, scope: Option<&[String]>) -> Result<(), Fail> {
    let mut dirs: Vec<String> = match scope {
        None => tree
            .nodes
            .iter()
            .filter(|(_, node)| node.is_dir && node.vault_id.is_none())
            .map(|(path, _)| path.clone())
            .collect(),
        Some(paths) => {
            let mut wanted = HashSet::new();
            for path in paths {
                let mut current = path.as_str();
                loop {
                    current = parent(current);
                    if current.is_empty() {
                        break;
                    }
                    match tree.nodes.get(current) {
                        Some(node) if node.is_dir && node.vault_id.is_none() => {
                            wanted.insert(current.to_string());
                        }
                        _ => break,
                    }
                }
            }
            wanted.into_iter().collect()
        }
    };
    dirs.sort_by_key(|path| (path.matches('/').count(), path.clone()));
    if dirs.is_empty() {
        return Ok(());
    }
    // The whole tree of missing directories in one call: a child names its parent by position
    // when the parent is made by the same call.
    let position: HashMap<&str, usize> = dirs.iter().enumerate().map(|(index, path)| (path.as_str(), index)).collect();
    let mut batch = Vec::with_capacity(dirs.len());
    for path in &dirs {
        let parent = match position.get(parent(path)) {
            Some(&index) => DirParent::Made(index),
            None => DirParent::Existing(parent_id(tree, path)?),
        };
        batch.push((parent, name(path).to_string()));
    }
    match vault.mkdirs(batch) {
        Ok(ids) => {
            for (path, id) in dirs.iter().zip(ids) {
                tree.nodes.get_mut(path).ok_or(Fail::Bad("directory disappeared"))?.vault_id = Some(id);
                tree.log_commit(path)?;
            }
        }
        Err(Error::AlreadyExists(_)) => {
            // Some name is taken: one at a time, adopting an existing directory.
            for path in &dirs {
                let parent = parent_id(tree, path)?;
                let id = match vault.mkdir(parent, name(path)) {
                    Ok(id) => id,
                    Err(Error::AlreadyExists(_)) => {
                        let id = vault.resolve(path)?;
                        if vault.stat(id)?.kind != Kind::Dir {
                            return Err(Error::AlreadyExists(name(path).to_string()).into());
                        }
                        id
                    }
                    Err(error) => return Err(error.into()),
                };
                tree.nodes.get_mut(path).ok_or(Fail::Bad("directory disappeared"))?.vault_id = Some(id);
                tree.log_commit(path)?;
            }
        }
        Err(error) => return Err(error.into()),
    }
    Ok(())
}

pub(super) fn parent_id(tree: &Tree, path: &str) -> Result<Id, Fail> {
    let parent = parent(path);
    if parent.is_empty() {
        return Ok(Id::ROOT);
    }
    tree.nodes.get(parent).and_then(|node| node.vault_id).ok_or(Fail::Bad("parent directory is not in the vault yet"))
}
