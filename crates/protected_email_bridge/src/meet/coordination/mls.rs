//! The meeting group itself (§21.19.4, §21.19.5, §21.19.8–§21.19.10): an RFC
//! 9420 group whose commits are checked against credentials, pre-shared key
//! and room policy before they are applied. No I/O happens here.
//!
//! openmls keeps proposals only while a commit is made or processed: it
//! refuses to encrypt with proposals pending, and a meeting must keep
//! talking. Between commits they wait in [`Group::queue`] as received.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;

use openmls::component::ComponentData;
use openmls::group::{AppDataUpdates, StageCommitError};
use openmls::prelude::tls_codec::{Deserialize as _, Serialize as _};
use openmls::prelude::{
    AppDataDictionary, AppDataDictionaryExtension, AppDataUpdateOperation, AppDataUpdateProposal, Capabilities,
    Ciphersuite, Credential as MlsCredential, CredentialType, CredentialWithKey, Extension, ExtensionType, Extensions,
    ExternalSendersExtension, GroupContext, GroupId, HpkePublicKey, JoinProposal, KeyPackage, KeyPackageBundle, KeyPackageIn,
    LeafNode, LeafNodeLifetimePolicy, LeafNodeParameters, Lifetime, MlsGroup, MlsGroupCreateConfig,
    MlsGroupJoinConfig, MlsMessageBodyIn, MlsMessageIn, MlsMessageOut, OpenMlsCrypto, OpenMlsProvider as _, OpenMlsRand,
    MIXED_PLAINTEXT_WIRE_FORMAT_POLICY, PreSharedKeyId, PreSharedKeyProposal, ProcessMessageError, ProcessedMessageContent, Proposal,
    ProposalOrRefType, ProposalType, ProtocolMessage, ProtocolVersion, Psk, QueuedProposal, RatchetTreeIn,
    RemoveProposal, RequiredCapabilitiesExtension, Sender, StagedCommit, StagedWelcome, UnknownExtension,
    Welcome,
};
use openmls_rust_crypto::OpenMlsRustCrypto;
use zeroize::Zeroizing;

use super::content::MediaType;
use super::credential::{CREDENTIAL_TYPE, Claims, Credential, IssuerKeys, verify_member};
use super::frame::{Frame, GroupState, TaggedTree};
use super::policy::{Action, Changes, ListUpdate, ParticipantList, Policy, Proposer, Template, component, role};
use super::psk::GroupPsks;
use super::wire::{Reader, Writer};
use crate::config::CoordinationConfig;
use crate::config::limits::meet as meet_limits;
use crate::config::limits::meet::coordination as limits;
use crate::error::{Error, Result};
use crate::meet::group::GroupKey;
use crate::util::{b64url_np, random_bytes};

const SUITE: Ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;
/// The `supported_wire_formats` and `required_wire_formats` extensions.
const SUPPORTED_WIRE_FORMATS: u16 = 0x0007;
const REQUIRED_WIRE_FORMATS: u16 = 0x0008;
const EMPTY_VECTOR: u8 = 0;
/// The components every group has, in this order.
const COMPONENTS: [u16; 7] = [
    component::LIST,
    component::SAFE_AAD,
    component::MEDIA_TYPES,
    component::ROOM_METADATA,
    component::ROLES,
    component::PARTICIPANTS,
    component::PREAUTHORIZATION,
];
/// Messages kept for epochs this client has not reached, and proposals
/// waiting for a commit: how many, and their octets.
const MAX_WAITING: usize = 2048;
const MAX_WAITING_OCTETS: usize = 32 * 1024 * 1024;
/// Commits kept while a proposal is missing. Members make one per epoch;
/// each is tried again with every proposal.
const MAX_PARKED: usize = 4;
/// How far ahead messages are kept. A client further behind joins again.
const MAX_EPOCHS_AHEAD: u64 = 64;

fn mls(e: impl std::fmt::Display) -> Error {
    Error::Crypto(format!("meeting group: {e}"))
}

fn outdated() -> Error {
    Error::Invalid("the client or the meeting is outdated".into())
}

/// The Padmé length of `n` octets: at most 12 % longer, leaking only
/// O(log log n) bits.
fn padme(n: usize) -> usize {
    if n < 2 {
        return n;
    }
    let e = n.ilog2();
    let s = e.checked_ilog2().unwrap_or(0) + 1;
    let mask = (1usize << e.saturating_sub(s)) - 1;
    (n + mask) & !mask
}

fn join_config(padding: usize) -> MlsGroupJoinConfig {
    MlsGroupJoinConfig::builder()
        .wire_format_policy(MIXED_PLAINTEXT_WIRE_FORMAT_POLICY)
        .max_past_epochs(limits::PAST_EPOCHS)
        .padding_size(padding)
        .use_ratchet_tree_extension(false)
        .build()
}

fn capabilities() -> Capabilities {
    Capabilities::new(
        None,
        Some(&[SUITE]),
        Some(&extension_types()),
        Some(&[ProposalType::AppDataUpdate, ProposalType::AppEphemeral]),
        Some(&[CredentialType::Other(CREDENTIAL_TYPE)]),
    )
}

fn extension_types() -> [ExtensionType; 3] {
    [
        ExtensionType::AppDataDictionary,
        ExtensionType::Unknown(SUPPORTED_WIRE_FORMATS),
        ExtensionType::Unknown(REQUIRED_WIRE_FORMATS),
    ]
}

fn component_list() -> Vec<u8> {
    let mut w = Writer::default();
    w.vector(|w| COMPONENTS.iter().for_each(|c| {
        w.u16(*c);
    }));
    w.finish()
}

fn media_types(types: &[MediaType]) -> Vec<u8> {
    let mut w = Writer::default();
    w.vector(|w| types.iter().for_each(|t| t.write(w)));
    w.finish()
}

fn dictionary(entries: impl IntoIterator<Item = (u16, Vec<u8>)>) -> Extension {
    let mut d = AppDataDictionary::new();
    for (id, data) in entries {
        d.insert(id, data);
    }
    Extension::AppDataDictionary(AppDataDictionaryExtension::new(d))
}

fn leaf_extensions(cfg: &CoordinationConfig) -> Result<Extensions<LeafNode>> {
    let mut types =
        vec![MediaType::text(), MediaType::new("text/plain"), MediaType::mimi_content()];
    types.extend(["image/png", "image/jpeg", "video/mp4"].map(MediaType::new));
    if !cfg.legacy_chat_media_type.is_empty() {
        types.push(MediaType::new(&cfg.legacy_chat_media_type));
    }
    Extensions::from_vec(vec![
        dictionary([
            (component::LIST, component_list()),
            (component::SAFE_AAD, vec![EMPTY_VECTOR]),
            (component::MEDIA_TYPES, media_types(&types)),
        ]),
        Extension::Unknown(SUPPORTED_WIRE_FORMATS, UnknownExtension(vec![EMPTY_VECTOR])),
    ])
    .map_err(mls)
}

/// What a client needs to become a member: its credential and the
/// pre-shared keys. Its key store holds the keys of its key packages.
pub struct Joiner {
    provider: OpenMlsRustCrypto,
    pub credential: Credential,
    issuers: IssuerKeys,
    psk_ids: [Vec<u8>; 2],
    agent_psk: Zeroizing<[u8; 32]>,
    link_name: String,
    cfg: Arc<CoordinationConfig>,
}

/// A new group state to upload (`POST v1/groupInfo`, §21.19.2).
#[derive(Debug, Clone)]
pub struct StateUpdate {
    /// `Data`.
    pub state: GroupState,
    /// `CommitData`: `None` for the creation of a group.
    pub commit: Option<Vec<u8>>,
    /// `Proposals`: the frames of the proposals committed by reference.
    pub proposals: Option<Vec<Vec<u8>>>,
    /// The Welcome of the added members.
    pub welcome: Option<Vec<u8>>,
}

/// A change this client commits.
pub enum Change {
    /// The queued proposals of others.
    Queued,
    /// Remove the members with these signature keys. (Not leaves: by the
    /// time this is committed, one may belong to somebody else.)
    Remove(Vec<[u8; 32]>),
    /// Remove the members with these signature keys, who have left, and take
    /// every user without a client off the participant list.
    CleanUp(Vec<[u8; 32]>),
    /// Remove every client of the participant with this UUID, and its user
    /// from the participant list unless another client is theirs.
    RemoveParticipant(String),
    /// Admit from the waiting room: the participant UUID the host was shown
    /// and the key package (TLS encoding).
    Admit(Vec<(String, Vec<u8>)>),
    /// Admit an agent by its key package.
    AdmitAgent(Vec<u8>),
    /// Switch the policy.
    Switch(Template),
}

/// What became of a received proposal or commit.
#[derive(Debug, PartialEq, Eq)]
pub enum Receipt {
    /// Of an older epoch or another group, or of an ignored type.
    Dropped,
    /// Kept until its epoch, or until a missing proposal arrives.
    Stored,
    /// The proposal waits for a commit of this epoch.
    Queued,
    /// The group moved on; the keys of every new epoch, oldest first.
    Advanced(Vec<GroupKey>),
    /// A commit removed this client.
    Removed,
    /// A commit that was waiting for this proposal was refused: as with an
    /// error of [`Group::receive_commit`], this client must join again.
    Refused(String),
}

/// The reference client leaves this octet at the end of its application
/// messages; RFC 9420 has none. It is read if there, never written.
const MESSAGE_END: u8 = 0;

fn parse_message(data: &[u8]) -> Result<MlsMessageBodyIn> {
    let mut rest = data;
    let m = MlsMessageIn::tls_deserialize(&mut rest).map_err(mls)?;
    if rest.is_empty() || rest == [MESSAGE_END] {
        Ok(m.extract())
    } else {
        Err(Error::Invalid("data after an MLS message".into()))
    }
}

fn parse_handshake(data: &[u8]) -> Result<ProtocolMessage> {
    match parse_message(data)? {
        MlsMessageBodyIn::PublicMessage(m) => Ok(m.into()),
        _ => Err(Error::Invalid("handshake messages of a meeting are public".into())),
    }
}

fn message_bytes(m: &MlsMessageOut) -> Result<Vec<u8>> {
    m.tls_serialize_detached().map_err(mls)
}

fn parse_tree(tree: &TaggedTree) -> Result<RatchetTreeIn> {
    match tree {
        TaggedTree::Full(b) => RatchetTreeIn::tls_deserialize_exact(b).map_err(mls),
        _ => Err(Error::Invalid("the group state has no ratchet tree".into())),
    }
}

/// How many members a group state (`Data`) has.
pub fn member_count(state: &GroupState) -> Result<usize> {
    Ok(parse_tree(&state.tree)?.full_leaves().count())
}

impl Joiner {
    pub fn new(
        credential: Credential,
        issuers: IssuerKeys,
        psks: &GroupPsks,
        link_name: &str,
        cfg: Arc<CoordinationConfig>,
    ) -> Result<Arc<Self>> {
        let provider = OpenMlsRustCrypto::default();
        for (id, key) in [(psks.meeting_id(), &psks.meeting), (psks.agent_id(), &psks.agent)] {
            PreSharedKeyId::external(id.to_vec(), Vec::new()).store(&provider, &key[..]).map_err(mls)?;
        }
        Ok(Arc::new(Self {
            provider,
            credential,
            issuers,
            psk_ids: [psks.meeting_id().to_vec(), psks.agent_id().to_vec()],
            agent_psk: psks.agent.clone(),
            link_name: link_name.into(),
            cfg,
        }))
    }

    pub fn link_name(&self) -> &str {
        &self.link_name
    }

    /// Whether this client has to commit its own joining, whatever the size
    /// of the group: with the waiting room on members can add nobody, and
    /// they do not add a key that is in the group already (its Welcome was
    /// lost).
    pub fn must_commit(&self, state: &GroupState) -> bool {
        let own = self.credential.key.public();
        let present = |t: RatchetTreeIn| t.full_leaves().any(|(_, l)| *l.signature_key().as_slice() == own);
        let template = || {
            let MlsMessageBodyIn::GroupInfo(info) = parse_message(&state.group_info).ok()? else { return None };
            let d = info.group_context().extensions().app_data_dictionary()?.dictionary();
            Template::identify(d.get(&component::ROLES)?, d.get(&component::PREAUTHORIZATION)?)
        };
        template().is_none_or(Template::waiting_room) || parse_tree(&state.tree).map_or(true, present)
    }

    fn credential_with_key(&self, audience: &str, now: i64) -> CredentialWithKey {
        CredentialWithKey {
            credential: MlsCredential::new(
                CredentialType::Other(CREDENTIAL_TYPE),
                self.credential.present(audience, now),
            ),
            signature_key: self.credential.key.public().to_vec().into(),
        }
    }

    fn verify(&self, credential: &MlsCredential, key: &[u8], now: Option<i64>) -> Result<Claims> {
        if credential.credential_type() != CredentialType::Other(CREDENTIAL_TYPE) {
            return Err(Error::Crypto("unsupported member credential type".into()));
        }
        verify_member(credential.serialized_content(), key, &self.issuers, &self.link_name, now)
    }

    fn psk_proposal(&self, agent: bool) -> Result<PreSharedKeyProposal> {
        let nonce = self.provider.rand().random_vec(SUITE.hash_length()).map_err(|e| mls(format!("{e:?}")))?;
        Ok(PreSharedKeyProposal::new(PreSharedKeyId::external(self.psk_ids[usize::from(agent)].clone(), nonce)))
    }

    /// Whether `id` names a key derived from the password that may be used
    /// here. The Service has the agent's key once captions ran in any
    /// meeting on this link, so that key only counts with an agent involved.
    fn is_valid_psk(&self, id: &PreSharedKeyId, with_agent: bool) -> bool {
        let [meeting, agent] = &self.psk_ids;
        matches!(id.psk(), Psk::External(e) if e.psk_id() == meeting || (with_agent && e.psk_id() == agent))
    }

    /// Create the meeting's group with this client as only member.
    pub fn create_group(self: &Arc<Self>, waiting_room: bool, now: i64) -> Result<(Group, StateUpdate)> {
        let template = Template::First { waiting_room };
        let user = self.credential.claims.user_uri()?;
        let own_role = template
            .preauthorized(&self.credential.claims)
            .ok_or_else(|| Error::NotAllowed("only a host can start a meeting with a waiting room".into()))?;
        let participants = ParticipantList(vec![(user, own_role)]);
        let room_uri = format!("mimi://{}/r/{}", self.cfg.room_domain, b64url_np(random_bytes(16)));
        let mut metadata = Writer::default();
        metadata.opaque(room_uri.as_bytes()).raw(&[EMPTY_VECTOR; 5]);
        let required = media_types(&[MediaType::text(), MediaType::new("image/png"), MediaType::new("image/jpeg")]);
        let context = Extensions::<GroupContext>::from_vec(vec![
            Extension::RequiredCapabilities(RequiredCapabilitiesExtension::new(
                &extension_types(),
                &[ProposalType::AppDataUpdate, ProposalType::AppEphemeral],
                &[CredentialType::Other(CREDENTIAL_TYPE)],
            )),
            Extension::ExternalSenders(ExternalSendersExtension::new()),
            dictionary([
                (component::LIST, component_list()),
                (component::SAFE_AAD, vec![EMPTY_VECTOR]),
                (component::MEDIA_TYPES, required),
                (component::PARTICIPANTS, participants.encode()),
                (component::ROOM_METADATA, metadata.finish()),
                (component::ROLES, template.roles_data().to_vec()),
                (component::PREAUTHORIZATION, template.preauthorization_data().to_vec()),
            ]),
            Extension::Unknown(REQUIRED_WIRE_FORMATS, UnknownExtension(vec![EMPTY_VECTOR])),
        ])
        .map_err(mls)?;
        let config = MlsGroupCreateConfig::builder()
            .ciphersuite(SUITE)
            .wire_format_policy(MIXED_PLAINTEXT_WIRE_FORMAT_POLICY)
            .max_past_epochs(limits::PAST_EPOCHS)
            .use_ratchet_tree_extension(false)
            .lifetime(self.lifetime(now))
            .capabilities(capabilities())
            .with_leaf_node_extensions(leaf_extensions(&self.cfg)?)
            .map_err(mls)?
            .with_group_context_extensions(context)
            .build();
        let id = format!("mimi://{}/g/{}_{}", self.cfg.group_domain, self.link_name, uuid::Uuid::new_v4());
        let group = MlsGroup::new_with_group_id(
            &self.provider,
            &self.credential.key,
            &config,
            GroupId::from_slice(id.as_bytes()),
            self.credential_with_key(&room_uri, now),
        )
        .map_err(mls)?;
        let mut group = Group::open(self.clone(), group)?;
        let mut update = group.commit(Vec::new(), Vec::new(), Vec::new(), false, now)?;
        group.apply()?;
        update.commit = None;
        update.proposals = None;
        Ok((group, update))
    }

    /// Join by external commit (§21.19.8). The group is only usable once
    /// the update was accepted; otherwise drop it.
    pub fn join_by_commit(self: &Arc<Self>, state: &GroupState, now: i64) -> Result<(Group, StateUpdate)> {
        let tree = parse_tree(&state.tree)?;
        let MlsMessageBodyIn::GroupInfo(info) = parse_message(&state.group_info)? else {
            return Err(Error::Invalid("the group state has no GroupInfo".into()));
        };
        let leaves: BTreeMap<u32, _> = tree
            .full_leaves()
            .map(|(i, l)| (i.u32(), (l.credential().clone(), l.signature_key().as_slice().to_vec())))
            .collect();
        let verified = MlsGroup::external_commit_builder()
            .with_ratchet_tree(tree)
            .with_config(join_config(0))
            .skip_lifetime_validation()
            .verify_group(&self.provider, info)
            .map_err(mls)?;
        let context = verified.group_context();
        let (policy, room_uri) = self.read_context(context.group_id(), context.extensions())?;
        let mut members = BTreeMap::new();
        for (i, (credential, key)) in &leaves {
            members.insert(*i, self.verify(credential, key, None)?);
        }
        policy.check_members(members.values())?;

        let own = &self.credential.claims;
        let mut proposals = Vec::new();
        // A leaf with this key goes with the commit (openmls sees to it); one
        // of this device with another key cannot be replaced.
        if members.values().any(|m| m.device_uri == own.device_uri && m.holder_key != own.holder_key) {
            return Err(Error::NotAllowed("this device is in the group with another key: obtain a new credential".into()));
        }
        if let Some(own_role) = policy.joins_as(own)? {
            let update = ListUpdate::adding(vec![(own.user_uri()?, own_role)]);
            proposals.push(list_proposal(&update));
        }
        let agent = members.values().any(Claims::is_agent);
        proposals.push(Proposal::PreSharedKey(Box::new(self.psk_proposal(agent)?)));
        let parameters = LeafNodeParameters::builder()
            .with_capabilities(capabilities())
            .with_extensions(leaf_extensions(&self.cfg)?)
            .build();
        let mut builder = verified
            .build_group(&self.provider, self.credential_with_key(&room_uri, now))
            .map_err(mls)?
            .leaf_node_parameters(parameters)
            .add_proposals(proposals)
            .load_psks(self.provider.storage())
            .map_err(mls)?
            .create_group_info(true)
            .use_ratchet_tree_extension(false);
        let updates = resolve_updates(&policy, builder.app_data_update_proposals())?;
        builder.with_app_data_dictionary_updates(updates);
        let (group, bundle) = builder
            .build(self.provider.rand(), self.provider.crypto(), &self.credential.key, |_| true)
            .map_err(mls)?
            .finalize(&self.provider)
            .map_err(mls)?;
        let update = StateUpdate {
            state: GroupState {
                tree: TaggedTree::Full(group.export_ratchet_tree().tls_serialize_detached().map_err(mls)?),
                group_info: group_info_bytes(bundle.group_info().cloned())?,
            },
            commit: Some(self.commit_frame(None, message_bytes(bundle.commit())?)),
            proposals: None,
            welcome: None,
        };
        Ok((Group::open(self.clone(), group)?, update))
    }

    fn commit_frame(&self, welcome: Option<Vec<u8>>, commit: Vec<u8>) -> Vec<u8> {
        Frame::Commit { room_id: self.link_name.clone(), welcome, commit }.encode()
    }

    fn lifetime(&self, now: i64) -> Lifetime {
        let end = self.credential.claims.expires_at.unwrap_or(now + limits::PRESENTATION_LIFETIME_SECS);
        let unix = |t: i64| u64::try_from(t - limits::KEY_PACKAGE_MARGIN_SECS).unwrap_or(0);
        Lifetime::init(unix(now), unix(end))
    }

    fn new_key_package(&self, now: i64) -> Result<KeyPackage> {
        Ok(self.new_bundle(now)?.into_key_package())
    }

    fn new_bundle(&self, now: i64) -> Result<KeyPackageBundle> {
        KeyPackage::builder()
            .key_package_lifetime(self.lifetime(now))
            .leaf_node_capabilities(capabilities())
            .leaf_node_extensions(leaf_extensions(&self.cfg)?)
            .build(SUITE, &self.provider, &self.credential.key, self.credential_with_key("", now))
            .map_err(mls)
    }

    /// A key package for a join request (§21.19.13); its Welcome is taken
    /// by [`Joiner::join_by_welcome`].
    pub fn key_package(&self, now: i64) -> Result<Vec<u8>> {
        self.new_key_package(now)?.tls_serialize_detached().map_err(mls)
    }

    /// An external Add proposal (an MLS message) for `POST v1/join`.
    pub fn external_add(&self, group_id: &[u8], epoch: u64, now: i64) -> Result<Vec<u8>> {
        self.check_group_id(group_id)?;
        let kp = self.new_key_package(now)?;
        let id = GroupId::from_slice(group_id);
        let m = JoinProposal::new::<<OpenMlsRustCrypto as openmls::prelude::OpenMlsProvider>::StorageProvider>(
            kp,
            id,
            epoch.into(),
            &self.credential.key,
        );
        message_bytes(&m.map_err(mls)?)
    }

    /// Join with a Welcome for one of this client's key packages.
    pub fn join_by_welcome(self: &Arc<Self>, welcome: &[u8], tree: &TaggedTree) -> Result<Group> {
        let welcome = Welcome::tls_deserialize_exact(welcome).map_err(mls)?;
        let join = StagedWelcome::build_from_welcome(&self.provider, &join_config(0), welcome).map_err(mls)?;
        // Without the password's key anyone, the Service included, could
        // have made this Welcome.
        let unbound = || Error::Crypto("the Welcome is not bound to the meeting password".into());
        let psk = match join.processed_welcome().psks() {
            [psk] if self.is_valid_psk(psk, true) => psk.clone(),
            _ => return Err(unbound()),
        };
        let staged = join
            .with_ratchet_tree(parse_tree(tree)?)
            .skip_lifetime_validation()
            .replace_old_group()
            .build()
            .map_err(mls)?;
        let group = Group::open(self.clone(), staged.into_group(&self.provider).map_err(mls)?)?;
        if self.is_valid_psk(&psk, group.has_agent()) { Ok(group) } else { Err(unbound()) }
    }

    fn check_group_id(&self, id: &[u8]) -> Result<()> {
        let prefix = format!("mimi://{}/g/{}_", self.cfg.group_domain, self.link_name);
        if id.starts_with(prefix.as_bytes()) {
            Ok(())
        } else {
            Err(Error::Invalid("the group belongs to another meeting".into()))
        }
    }

    /// The policy and room URI of a group of this meeting.
    fn read_context(&self, id: &GroupId, context: &Extensions<GroupContext>) -> Result<(Policy, String)> {
        self.check_group_id(id.as_slice())?;
        let d = context.app_data_dictionary().ok_or_else(outdated)?.dictionary();
        let get = |id: u16| d.get(&id).ok_or_else(outdated);
        let template = Template::identify(get(component::ROLES)?, get(component::PREAUTHORIZATION)?).ok_or_else(outdated)?;
        let participants = ParticipantList::decode(get(component::PARTICIPANTS)?)?;
        let room_uri = Reader::new(get(component::ROOM_METADATA)?).text()?;
        Ok((Policy { template, participants }, room_uri))
    }
}

fn group_info_bytes(info: Option<openmls::messages::group_info::GroupInfo>) -> Result<Vec<u8>> {
    message_bytes(&MlsMessageOut::from(info.ok_or_else(|| mls("no GroupInfo"))?))
}

fn remove_proposal(leaf: u32) -> Proposal {
    // openmls has no public constructor; the encoding is the leaf index.
    let p = RemoveProposal::tls_deserialize_exact(leaf.to_be_bytes()).expect("a leaf index");
    Proposal::Remove(Box::new(p))
}

fn update_proposal(id: u16, data: Vec<u8>) -> Proposal {
    Proposal::AppDataUpdate(Box::new(AppDataUpdateProposal::update(id, data)))
}

fn list_proposal(update: &ListUpdate) -> Proposal {
    update_proposal(component::PARTICIPANTS, update.encode())
}

/// The dictionary entries after the updates of a commit: differences for the
/// participant list, whole values for the rest (§21.19.9).
fn resolve_updates<'a>(
    policy: &Policy,
    updates: impl Iterator<Item = &'a AppDataUpdateProposal>,
) -> Result<Option<AppDataUpdates>> {
    let mut participants = policy.participants.clone();
    let mut changes = openmls::group::AppDataDictionaryUpdater::new(None);
    for u in updates {
        let AppDataUpdateOperation::Update(data) = u.operation() else {
            return Err(Error::NotAllowed("a component of the group cannot be removed".into()));
        };
        let value = if u.component_id() == component::PARTICIPANTS {
            participants = participants.apply(&ListUpdate::decode(data.as_slice())?)?;
            participants.encode()
        } else {
            data.as_slice().to_vec()
        };
        changes.set(ComponentData::from_parts(u.component_id(), value.into()));
    }
    Ok(changes.changes())
}

/// A queued proposal, read and verified.
struct Pending {
    raw: Vec<u8>,
    queued: QueuedProposal,
    proposer: Proposer,
    action: Action,
}

impl Pending {
    fn list_update(&self) -> Option<ListUpdate> {
        match &self.action {
            Action::Update(component::PARTICIPANTS, data) => ListUpdate::decode(data).ok(),
            _ => None,
        }
    }
}

/// A commit ready to be applied: the policy after it and the credentials it
/// brings.
struct Checked {
    policy: Policy,
    verified: Vec<(Vec<u8>, Claims)>,
}

/// Messages of an epoch not reached yet.
#[derive(Default)]
struct Stored {
    proposals: Vec<Vec<u8>>,
    commits: Vec<Vec<u8>>,
}

/// The meeting's group as this client sees it.
pub struct Group {
    joiner: Arc<Joiner>,
    group: MlsGroup,
    policy: Policy,
    room_uri: String,
    members: BTreeMap<u32, Claims>,
    /// Every credential verified in this group, by its content. Messages of
    /// earlier epochs may come from members who have left.
    verified: HashMap<Vec<u8>, Claims>,
    queue: Vec<Vec<u8>>,
    /// Proposals and commits of later epochs.
    later: BTreeMap<u64, Stored>,
    /// Commits of this epoch with a proposal missing.
    parked: Vec<Vec<u8>>,
    pending: Option<Checked>,
}

impl Group {
    fn open(joiner: Arc<Joiner>, group: MlsGroup) -> Result<Self> {
        if group.ciphersuite() != SUITE {
            return Err(outdated());
        }
        let (policy, room_uri) = joiner.read_context(group.group_id(), group.extensions())?;
        let mut g = Self {
            joiner,
            group,
            policy,
            room_uri,
            members: BTreeMap::new(),
            verified: HashMap::new(),
            queue: Vec::new(),
            later: BTreeMap::new(),
            parked: Vec::new(),
            pending: None,
        };
        g.read_members()?;
        g.policy.check_members(g.members.values())?;
        Ok(g)
    }

    /// Rebuild the member map, verifying credentials not seen before.
    fn read_members(&mut self) -> Result<()> {
        let mut members = BTreeMap::new();
        for m in self.group.members() {
            let content = m.credential.serialized_content();
            let claims = match self.verified.get(content) {
                Some(c) if c.holder_key[..] == m.signature_key => c.clone(),
                _ => {
                    let c = self.joiner.verify(&m.credential, &m.signature_key, None)?;
                    self.verified.insert(content.to_vec(), c.clone());
                    c
                }
            };
            members.insert(m.index.u32(), claims);
        }
        self.members = members;
        Ok(())
    }

    pub fn epoch(&self) -> u64 {
        self.group.epoch().as_u64()
    }

    pub fn group_id(&self) -> &[u8] {
        self.group.group_id().as_slice()
    }

    pub fn members(&self) -> &BTreeMap<u32, Claims> {
        &self.members
    }

    pub fn policy(&self) -> &Policy {
        &self.policy
    }

    /// The random room URI of the group's metadata.
    pub fn room_uri(&self) -> &str {
        &self.room_uri
    }

    pub fn own_leaf(&self) -> u32 {
        self.group.own_leaf_index().u32()
    }

    pub fn own_claims(&self) -> &Claims {
        &self.joiner.credential.claims
    }

    pub fn is_admin(&self) -> bool {
        self.policy.is_admin(self.own_claims())
    }

    pub fn has_agent(&self) -> bool {
        self.members.values().any(Claims::is_agent)
    }

    pub fn has_queued(&self) -> bool {
        !self.queue.is_empty()
    }

    /// *G*ₑ: the exporter secret `meet-key` of this epoch.
    pub fn key(&self) -> Result<GroupKey> {
        let secret = self
            .group
            .export_secret(self.joiner.provider.crypto(), meet_limits::GROUP_EXPORTER_LABEL, &[], 32)
            .map_err(mls)?;
        let mut key = Zeroizing::new([0; 32]);
        key.copy_from_slice(secret.as_slice());
        Ok(GroupKey { epoch: self.epoch(), key })
    }

    /// The verification code: the epoch authenticator in hexadecimal.
    pub fn display_code(&self) -> String {
        hex::encode(self.group.epoch_authenticator().as_slice())
    }

    /// Encrypt an application message.
    pub fn seal(&mut self, plaintext: &[u8]) -> Result<Vec<u8>> {
        // The padded content is the plaintext vector and the signature
        // vector (2 + 64 octets). openmls pads content and tag to a multiple
        // of a block, so one block of the wanted size gives that size.
        let mut w = Writer::default();
        w.opaque(plaintext);
        let content = w.finish().len() + 2 + 64;
        let block = padme(content) + meet_limits::TAG_OCTETS;
        self.group.set_configuration(self.joiner.provider.storage(), &join_config(block)).map_err(mls)?;
        let m = self.group.create_message(&self.joiner.provider, &self.joiner.credential.key, plaintext).map_err(mls)?;
        message_bytes(&m)
    }

    /// Decrypt an application message → (the sender's claims, plaintext).
    pub fn open_message(&mut self, ciphertext: &[u8]) -> Result<(Claims, Vec<u8>)> {
        let MlsMessageBodyIn::PrivateMessage(m) = parse_message(ciphertext)? else {
            return Err(Error::Invalid("not an encrypted meeting message".into()));
        };
        let m = ProtocolMessage::from(m);
        if m.is_handshake_message() {
            return Err(Error::Invalid("not an application message".into()));
        }
        let p = self.group.process_message(&self.joiner.provider, m).map_err(mls)?;
        let claims = self
            .verified
            .get(p.credential().serialized_content())
            .cloned()
            .ok_or_else(|| Error::Crypto("message from an unknown member".into()))?;
        match p.into_content() {
            ProcessedMessageContent::ApplicationMessage(m) => Ok((claims, m.into_bytes())),
            ProcessedMessageContent::OwnPrivateMessage => Err(Error::Invalid("this client's own message".into())),
            _ => Err(Error::Invalid("not an application message".into())),
        }
    }

    // -- Receiving ----------------------------------------------------------

    /// Take a proposal (an MLS message, §21.19.10).
    pub fn receive_proposal(&mut self, raw: &[u8], now: i64) -> Result<Receipt> {
        let m = parse_handshake(raw)?;
        if m.group_id() != self.group.group_id() || m.content_type() != openmls::prelude::ContentType::Proposal {
            return Ok(Receipt::Dropped);
        }
        let epoch = m.epoch().as_u64();
        if epoch < self.epoch() {
            return Ok(Receipt::Dropped);
        }
        if epoch > self.epoch() {
            return Ok(self.store_later(epoch, raw, false));
        }
        if Self::is_full(self.queue.iter(), raw) || self.queue.iter().any(|q| q == raw) {
            return Ok(Receipt::Dropped);
        }
        self.read_proposal(raw, now)?;
        self.queue.push(raw.to_vec());
        for commit in std::mem::take(&mut self.parked) {
            match self.receive_commit(&commit, now) {
                Ok(Receipt::Stored) => {}
                Ok(r) => return Ok(r),
                Err(e) => return Ok(Receipt::Refused(e.to_string())),
            }
        }
        Ok(Receipt::Queued)
    }

    /// Whether `waiting` leaves no room for `raw`. The queue and what is kept
    /// for later have room of their own: the latter is not verified, and must
    /// not keep this epoch's proposals out.
    fn is_full<'a>(waiting: impl Iterator<Item = &'a Vec<u8>>, raw: &[u8]) -> bool {
        let (n, octets) = waiting.fold((0, raw.len()), |(n, o), m| (n + 1, o + m.len()));
        n >= MAX_WAITING || octets > MAX_WAITING_OCTETS
    }

    fn store_later(&mut self, epoch: u64, raw: &[u8], commit: bool) -> Receipt {
        let later = self.later.values().flat_map(|l| l.proposals.iter().chain(&l.commits));
        if epoch - self.epoch() > MAX_EPOCHS_AHEAD || Self::is_full(later, raw) {
            return Receipt::Dropped;
        }
        let l = self.later.entry(epoch).or_default();
        let to = if commit { &mut l.commits } else { &mut l.proposals };
        if !to.iter().any(|m| m == raw) {
            to.push(raw.to_vec());
        }
        Receipt::Stored
    }

    /// Read a proposal of this epoch. Types other than Add, Remove and
    /// application-data updates are an error.
    fn read_proposal(&mut self, raw: &[u8], now: i64) -> Result<Pending> {
        let policy = LeafNodeLifetimePolicy::VerifyAt(now.max(0) as u64);
        let p = self
            .group
            .process_message_with_lifetime_policy(&self.joiner.provider, parse_handshake(raw)?, policy)
            .map_err(mls)?;
        let (ProcessedMessageContent::ProposalMessage(queued)
        | ProcessedMessageContent::ExternalJoinProposalMessage(queued)) = p.into_content()
        else {
            return Err(Error::Invalid("not a proposal".into()));
        };
        let (proposer, action) = self.action(&queued, now, &mut Vec::new())?;
        if matches!(action, Action::Neutral | Action::Other) {
            return Err(Error::NotAllowed("this proposal type is not used in meetings".into()));
        }
        Ok(Pending { raw: raw.to_vec(), queued: *queued, proposer, action })
    }

    /// What a proposal asks for. New credentials are verified and noted.
    fn action(&self, p: &QueuedProposal, now: i64, verified: &mut Vec<(Vec<u8>, Claims)>) -> Result<(Proposer, Action)> {
        let proposer = match p.sender() {
            Sender::Member(i) => Proposer::Member(i.u32()),
            Sender::NewMemberProposal | Sender::NewMemberCommit => Proposer::Joiner,
            Sender::External(_) => return Err(Error::NotAllowed("meetings have no external senders".into())),
        };
        let action = match p.proposal() {
            Proposal::Add(add) => {
                let leaf = add.key_package().leaf_node();
                let claims = self.joiner.verify(leaf.credential(), leaf.signature_key().as_slice(), Some(now))?;
                verified.push((leaf.credential().serialized_content().to_vec(), claims.clone()));
                Action::Add(claims)
            }
            Proposal::Remove(r) => Action::Remove(r.removed().u32()),
            Proposal::AppDataUpdate(u) => match u.operation() {
                AppDataUpdateOperation::Update(data) => Action::Update(u.component_id(), data.as_slice().to_vec()),
                AppDataUpdateOperation::Remove => Action::Other,
            },
            Proposal::PreSharedKey(_) | Proposal::AppEphemeral(_) => Action::Neutral,
            Proposal::ExternalInit(_) if *p.sender() == Sender::NewMemberCommit => Action::Neutral,
            _ => Action::Other,
        };
        Ok((proposer, action))
    }

    /// Take a commit (an MLS message). An error means that the group went on
    /// without this client's consent: it must leave and join again.
    pub fn receive_commit(&mut self, raw: &[u8], now: i64) -> Result<Receipt> {
        let mut keys = Vec::new();
        let mut next = vec![raw.to_vec()];
        while let Some(raw) = next.pop() {
            match self.receive_one(&raw, now)? {
                Receipt::Advanced(k) => {
                    keys.extend(k);
                    let epoch = self.epoch();
                    self.later = self.later.split_off(&epoch);
                    let l = self.later.remove(&epoch).unwrap_or_default();
                    self.queue = l.proposals;
                    next = l.commits;
                }
                Receipt::Removed => return Ok(Receipt::Removed),
                r if keys.is_empty() && next.is_empty() => return Ok(r),
                _ => {}
            }
        }
        Ok(Receipt::Advanced(keys))
    }

    fn receive_one(&mut self, raw: &[u8], now: i64) -> Result<Receipt> {
        let m = parse_handshake(raw)?;
        if m.group_id() != self.group.group_id() || m.content_type() != openmls::prelude::ContentType::Commit {
            return Ok(Receipt::Dropped);
        }
        let epoch = m.epoch().as_u64();
        if epoch < self.epoch() {
            return Ok(Receipt::Dropped);
        }
        if epoch > self.epoch() {
            return Ok(self.store_later(epoch, raw, true));
        }
        // Commits are sent and received in turn, so one still pending here was
        // given up while it was being sent.
        self.discard()?;
        let staged = self.stage(m, now);
        self.group.clear_pending_proposals(self.joiner.provider.storage()).map_err(mls)?;
        let Some((staged, checked)) = staged? else {
            if self.parked.len() < MAX_PARKED && !self.parked.iter().any(|c| c == raw) {
                self.parked.push(raw.to_vec());
            }
            return Ok(Receipt::Stored);
        };
        let removed = staged.self_removed();
        self.group.merge_staged_commit(&self.joiner.provider, staged).map_err(mls)?;
        if removed {
            return Ok(Receipt::Removed);
        }
        self.advance(checked)?;
        Ok(Receipt::Advanced(vec![self.key()?]))
    }

    /// Process a commit of this epoch and check it. `None` when it refers to
    /// a proposal not received yet.
    fn stage(&mut self, m: ProtocolMessage, now: i64) -> Result<Option<(StagedCommit, Checked)>> {
        for raw in self.queue.clone() {
            if let Ok(p) = self.read_proposal(&raw, now) {
                self.group.store_pending_proposal(self.joiner.provider.storage(), p.queued).map_err(mls)?;
            }
        }
        let policy = LeafNodeLifetimePolicy::VerifyAt(now.max(0) as u64);
        let p = match self.group.process_message_with_lifetime_policy(&self.joiner.provider, m, policy) {
            Err(ProcessMessageError::InvalidCommit(StageCommitError::MissingProposal)) => return Ok(None),
            r => r.map_err(mls)?,
        };
        let sender = p.sender().clone();
        let staged = match p.into_content() {
            ProcessedMessageContent::StagedCommitMessage(c) => *c,
            ProcessedMessageContent::UnresolvedAppDataCommit(c) => {
                // The updates listed leave out proposals that are missing,
                // so those that do not fit may only be incomplete: staging
                // tells, as it looks for missing proposals first.
                let (updates, misfit) = match resolve_updates(&self.policy, c.app_data_update_proposals()) {
                    Ok(u) => (u, None),
                    Err(e) => (None, Some(e)),
                };
                match (self.group.stage_app_data_commit(&self.joiner.provider, *c, updates), misfit) {
                    (Err(StageCommitError::MissingProposal), _) => return Ok(None),
                    (_, Some(e)) => return Err(e),
                    (r, None) => r.map_err(mls)?,
                }
            }
            _ => return Err(Error::Invalid("not a commit".into())),
        };
        let checked = self.check(&staged, &sender, now)?;
        Ok(Some((staged, checked)))
    }

    /// The checks a commit must pass before it is applied: credentials
    /// (§21.19.3), the pre-shared key (§21.19.4) and the policy (§21.19.9).
    fn check(&self, staged: &StagedCommit, sender: &Sender, now: i64) -> Result<Checked> {
        let mut verified = Vec::new();
        let leaf = staged
            .update_path_leaf_node()
            .ok_or_else(|| Error::NotAllowed("a commit without an update path".into()))?;
        let content = leaf.credential().serialized_content();
        let key = leaf.signature_key().as_slice();
        let joiner = match sender {
            Sender::NewMemberCommit => {
                let claims = self.joiner.verify(leaf.credential(), key, Some(now))?;
                verified.push((content.to_vec(), claims.clone()));
                Some(claims)
            }
            Sender::Member(i) => {
                let old = self.members.get(&i.u32()).ok_or_else(|| mls("commit from an unknown member"))?;
                if !self.verified.contains_key(content) {
                    let new = self.joiner.verify(leaf.credential(), key, Some(now))?;
                    if new.device_uri != old.device_uri {
                        return Err(Error::NotAllowed("a credential update changed the member's identity".into()));
                    }
                    verified.push((content.to_vec(), new));
                }
                if old.holder_key[..] != *key || self.verified.get(content).is_some_and(|c| c.device_uri != old.device_uri) {
                    return Err(Error::NotAllowed("a credential update changed the member's identity".into()));
                }
                None
            }
            _ => return Err(Error::NotAllowed("commit from outside the group".into())),
        };
        let mut psks = Vec::new();
        let mut proposals = Vec::new();
        for p in staged.queued_proposals() {
            if let Proposal::PreSharedKey(psk) = p.proposal() {
                psks.push((psk.psk(), p.proposal_or_ref_type()));
            }
            proposals.push(self.action(p, now, &mut verified)?);
        }
        let with_agent =
            self.has_agent() || proposals.iter().any(|(_, a)| matches!(a, Action::Add(c) if c.is_agent()));
        let bound = matches!(&psks[..], [(id, ProposalOrRefType::Proposal)] if self.joiner.is_valid_psk(id, with_agent));
        if !bound {
            return Err(Error::NotAllowed("a commit that is not bound to the meeting password".into()));
        }
        let policy =
            self.policy.check(&Changes { members: &self.members, joiner: joiner.as_ref(), proposals: &proposals })?;
        // The checks above see each proposal once; the new context was made
        // from the commit as written, which may name one twice.
        let (applied, room_uri) = self.joiner.read_context(self.group.group_id(), staged.group_context().extensions())?;
        if applied != policy || room_uri != self.room_uri {
            return Err(Error::NotAllowed("a commit whose result differs from its proposals".into()));
        }
        Ok(Checked { policy, verified })
    }

    fn advance(&mut self, checked: Checked) -> Result<()> {
        self.queue.clear();
        self.parked.clear();
        self.verified.extend(checked.verified);
        self.policy = checked.policy;
        self.read_members()?;
        Ok(())
    }

    // -- Committing ---------------------------------------------------------

    /// Prepare a commit. `None` when nothing is left to commit. The commit
    /// is pending until [`Group::apply`] or [`Group::discard`].
    pub fn prepare(&mut self, change: &Change, now: i64) -> Result<Option<StateUpdate>> {
        let mut refs = Vec::new();
        let mut inline = Vec::new();
        let mut adds = Vec::new();
        let mut agent = self.has_agent();
        match change {
            Change::Queued => {
                let (accepted, added) = self.select_queued(now);
                if accepted.is_empty() {
                    self.queue.clear();
                    return Ok(None);
                }
                agent |= accepted.iter().any(|p| matches!(&p.action, Action::Add(c) if c.is_agent()));
                inline.extend((!added.is_empty()).then(|| list_proposal(&added)));
                refs = accepted;
            }
            Change::Remove(_) | Change::CleanUp(_) | Change::RemoveParticipant(_) => {
                let own = self.own_leaf();
                let chosen = |m: &Claims| match change {
                    Change::Remove(keys) | Change::CleanUp(keys) => keys.contains(&m.holder_key),
                    Change::RemoveParticipant(uuid) => m.participant_uuid == *uuid,
                    _ => false,
                };
                let leaves: BTreeSet<u32> =
                    self.members.iter().filter(|(l, m)| **l != own && chosen(m)).map(|(l, _)| *l).collect();
                // A listed user gets past the waiting room without a host, so
                // the entry goes in the same commit (§21.19.11).
                let users: BTreeSet<String> = match change {
                    Change::RemoveParticipant(uuid) => self.users_of(uuid),
                    Change::CleanUp(_) => self.policy.participants.0.iter().map(|(u, _)| u.clone()).collect(),
                    _ => BTreeSet::new(),
                };
                let update = self.unlisting(&users, &leaves);
                if leaves.is_empty() && update.is_empty() {
                    return Ok(None);
                }
                inline.extend(leaves.iter().copied().map(remove_proposal));
                inline.extend((!update.is_empty()).then(|| list_proposal(&update)));
            }
            Change::Admit(packages) => {
                // The waiting room always uses the meeting's key (§21.19.4).
                agent = false;
                let mut devices: BTreeSet<_> = self.members.values().map(|m| m.device_uri.clone()).collect();
                let mut users = BTreeSet::new();
                for (uuid, kp) in packages {
                    let (kp, claims) = self.read_admission(uuid, kp, now)?;
                    // A device that is in the group already counts as admitted.
                    if devices.insert(claims.device_uri.clone()) {
                        adds.push(kp);
                        users.insert(claims.user_uri()?);
                    }
                }
                if adds.is_empty() {
                    return Ok(None);
                }
                users.retain(|u| self.policy.participants.role(u).is_none());
                let update = ListUpdate::adding(users.into_iter().map(|u| (u, role::MEMBER)).collect());
                inline.extend((!update.is_empty()).then(|| list_proposal(&update)));
            }
            Change::AdmitAgent(kp) => {
                agent = true;
                let (kp, claims) = self.read_key_package(kp, now)?;
                if !claims.is_agent() {
                    return Err(Error::NotAllowed("the key package is not an agent's".into()));
                }
                if self.members.values().any(|m| m.device_uri == claims.device_uri) {
                    return Ok(None);
                }
                adds.push(kp);
                let user = claims.user_uri()?;
                if self.policy.participants.role(&user).is_none() {
                    inline.push(list_proposal(&ListUpdate::adding(vec![(user, role::AGENT)])));
                }
            }
            Change::Switch(to) => {
                agent = false;
                if *to == self.policy.template {
                    return Ok(None);
                }
                inline.push(update_proposal(component::ROLES, to.roles_data().to_vec()));
                inline.push(update_proposal(component::PREAUTHORIZATION, to.preauthorization_data().to_vec()));
            }
        }
        match self.commit(refs, adds, inline, agent, now) {
            // Whatever is wrong with someone's Add must not keep the others'
            // departures from being committed.
            Err(_) if matches!(change, Change::Queued) && self.drop_queued_adds(now) => self.prepare(change, now),
            r => r.map(Some),
        }
    }

    /// The users the participant with this UUID has been in this group,
    /// also when its client is gone already.
    fn users_of(&self, uuid: &str) -> BTreeSet<String> {
        self.verified.values().filter(|c| c.participant_uuid == uuid).filter_map(|c| c.user_uri().ok()).collect()
    }

    /// The update that takes those of `users` off the list who have no client
    /// once `leaves` are gone. All guests are one user (§21.19.11). A banned
    /// user stays listed: the entry is the ban.
    fn unlisting(&self, users: &BTreeSet<String>, leaves: &BTreeSet<u32>) -> ListUpdate {
        let staying: BTreeSet<String> =
            self.members.iter().filter(|(l, _)| !leaves.contains(l)).filter_map(|(_, m)| m.user_uri().ok()).collect();
        let list = &self.policy.participants;
        let present = |r| matches!(r, role::MEMBER | role::ADMIN | role::AGENT);
        let gone = users.iter().filter(|u| !staying.contains(*u) && list.role(u).is_some_and(present));
        list.removing(gone.map(String::as_str))
    }

    /// Whether [`Change::CleanUp`] of these members would take someone off
    /// the participant list.
    pub fn has_departed_users(&self, keys: &[[u8; 32]]) -> bool {
        let leaves = self.members.iter().filter(|(_, m)| keys.contains(&m.holder_key)).map(|(l, _)| *l).collect();
        let users = self.policy.participants.0.iter().map(|(u, _)| u.clone()).collect();
        !self.unlisting(&users, &leaves).is_empty()
    }

    /// Take the Adds out of the queue; `false` when there were none.
    fn drop_queued_adds(&mut self, now: i64) -> bool {
        let before = self.queue.len();
        for raw in std::mem::take(&mut self.queue) {
            if self.read_proposal(&raw, now).is_ok_and(|p| !matches!(p.action, Action::Add(_))) {
                self.queue.push(raw);
            }
        }
        self.queue.len() < before
    }

    /// The key package of a join request. The host decided on the
    /// participant the Service named, so it must be that participant's.
    fn read_admission(&self, uuid: &str, data: &[u8], now: i64) -> Result<(KeyPackage, Claims)> {
        let (kp, claims) = self.read_key_package(data, now)?;
        if claims.is_agent() || !claims.participant_uuid.eq_ignore_ascii_case(uuid) {
            return Err(Error::NotAllowed("the join request is somebody else's".into()));
        }
        Ok((kp, claims))
    }

    /// Whether a join request can be admitted.
    pub fn check_admission(&self, uuid: &str, key_package: &[u8], now: i64) -> Result<()> {
        self.read_admission(uuid, key_package, now).map(|_| ())
    }

    fn read_key_package(&self, data: &[u8], now: i64) -> Result<(KeyPackage, Claims)> {
        let kp = KeyPackageIn::tls_deserialize_exact(data)
            .map_err(mls)?
            .validate_with_lifetime_policy(
                self.joiner.provider.crypto(),
                ProtocolVersion::Mls10,
                LeafNodeLifetimePolicy::VerifyAt(now.max(0) as u64),
            )
            .map_err(mls)?;
        self.check_addable(&kp, now)?;
        let leaf = kp.leaf_node();
        let claims = self.joiner.verify(leaf.credential(), leaf.signature_key().as_slice(), Some(now))?;
        Ok((kp, claims))
    }

    /// Whether the group can take this client (required capabilities,
    /// lifetime): one that cannot be added would fail the whole commit.
    fn check_addable(&self, kp: &KeyPackage, now: i64) -> Result<()> {
        let policy = LeafNodeLifetimePolicy::VerifyAt(now.max(0) as u64);
        self.group.public_group().validate_key_package_for_add_with_lifetime_policy(kp, policy).map_err(mls)?;
        // A device that is in the group already is not added again.
        let own = kp.leaf_node().signature_key().as_slice();
        let key = kp.leaf_node().encryption_key().tls_serialize_detached().map_err(mls)?;
        let key = Reader::new(&key).opaque()?;
        if self.group.members().any(|m| m.encryption_key == key && m.signature_key != own) {
            return Err(mls("the key package reuses a member's key"));
        }
        Ok(())
    }

    /// The queued proposals that can be committed together, with the
    /// participants to list for them.
    ///
    /// They are taken or dropped per proposer. Differences of the participant
    /// list are applied one after the other while each was made against the
    /// same list, so removals go last, the highest index first; one that would
    /// still hit somebody else is left out (§21.19.9). Of a proposer whose
    /// proposals do not fit together only the leaf removals are kept.
    fn select_queued(&mut self, now: i64) -> (Vec<Pending>, ListUpdate) {
        let mut by_proposer: Vec<Vec<Pending>> = Vec::new();
        let own = self.own_leaf();
        let mut removed = BTreeSet::new();
        let mut added_keys = BTreeSet::new();
        let mut devices: BTreeSet<String> = self.members.values().map(|m| m.device_uri.clone()).collect();
        for raw in self.queue.clone() {
            let Ok(p) = self.read_proposal(&raw, now) else { continue };
            if let Proposal::Add(add) = p.queued.proposal()
                && self.check_addable(add.key_package(), now).is_err()
            {
                continue;
            }
            let keep = match &p.action {
                Action::Remove(l) => *l != own && self.members.contains_key(l) && removed.insert(*l),
                Action::Add(c) => {
                    !self.members.values().any(|m| m.holder_key == c.holder_key)
                        && added_keys.insert(c.holder_key)
                        && devices.insert(c.device_uri.clone())
                }
                _ => true,
            };
            if !keep {
                continue;
            }
            let same = |g: &&mut Vec<Pending>| matches!(p.proposer, Proposer::Member(_)) && g[0].proposer == p.proposer;
            match by_proposer.iter_mut().find(same) {
                Some(g) => g.push(p),
                None => by_proposer.push(vec![p]),
            }
        }
        let highest = |g: &[Pending]| {
            let updates = g.iter().filter_map(|p| p.list_update());
            updates.flat_map(|u| u.removed).max().map(std::cmp::Reverse)
        };
        for g in &mut by_proposer {
            g.sort_by_key(|p| highest(std::slice::from_ref(p)));
        }
        by_proposer.sort_by_key(|g| highest(g));
        let mut accepted: Vec<Pending> = Vec::new();
        for group in by_proposer {
            let before = accepted.len();
            accepted.extend(group);
            if self.fits(&accepted).is_some() {
                continue;
            }
            let removals: Vec<Pending> =
                accepted.drain(before..).filter(|p| matches!(p.action, Action::Remove(_))).collect();
            accepted.extend(removals);
            if self.fits(&accepted).is_none() {
                accepted.truncate(before);
            }
        }
        let added = self.fits(&accepted).unwrap_or_default();
        (accepted, added)
    }

    /// The list additions that make `proposals` a valid commit of this
    /// client, or `None` when there are none.
    fn fits(&self, proposals: &[Pending]) -> Option<ListUpdate> {
        let updates: Vec<_> = proposals.iter().filter_map(Pending::list_update).collect();
        if !self.policy.participants.keeps_intent(&updates) {
            return None;
        }
        let mut actions: Vec<_> = proposals.iter().map(|p| (p.proposer, p.action.clone())).collect();
        let mut users: BTreeMap<String, u32> = BTreeMap::new();
        for p in proposals {
            if let Action::Add(c) = &p.action {
                let user = c.user_uri().ok()?;
                if self.policy.participants.role(&user).is_none() {
                    users.insert(user, if c.is_agent() { role::AGENT } else { role::MEMBER });
                }
            }
        }
        let update = ListUpdate::adding(users.into_iter().collect());
        if !update.is_empty() {
            let action = Action::Update(component::PARTICIPANTS, update.encode());
            actions.push((Proposer::Member(self.own_leaf()), action));
        }
        self.policy.check(&Changes { members: &self.members, joiner: None, proposals: &actions }).ok()?;
        Some(update)
    }

    fn commit(
        &mut self,
        refs: Vec<Pending>,
        adds: Vec<KeyPackage>,
        mut inline: Vec<Proposal>,
        agent: bool,
        now: i64,
    ) -> Result<StateUpdate> {
        self.discard()?;
        inline.push(Proposal::PreSharedKey(Box::new(self.joiner.psk_proposal(agent)?)));
        let frames = refs.iter().map(|p| Frame::Proposal {
            room_id: self.joiner.link_name.clone(),
            proposal: p.raw.clone(),
        });
        let frames: Vec<_> = frames.map(|f| f.encode()).collect();
        for p in refs {
            self.group.store_pending_proposal(self.joiner.provider.storage(), p.queued).map_err(mls)?;
        }
        let r = self.commit_staged(adds, inline, now);
        if r.is_err() {
            self.discard()?;
        }
        // Messages can be sealed again while the commit is on its way.
        self.group.clear_pending_proposals(self.joiner.provider.storage()).map_err(mls)?;
        let (state, welcome, commit) = r?;
        Ok(StateUpdate {
            state,
            commit: Some(self.joiner.commit_frame(welcome.clone(), commit)),
            proposals: (!frames.is_empty()).then_some(frames),
            welcome,
        })
    }

    fn commit_staged(
        &mut self,
        adds: Vec<KeyPackage>,
        inline: Vec<Proposal>,
        now: i64,
    ) -> Result<(GroupState, Option<Vec<u8>>, Vec<u8>)> {
        let p = &self.joiner.provider;
        let mut builder = self
            .group
            .commit_builder()
            .force_self_update(true)
            .leaf_node_lifetime_policy(LeafNodeLifetimePolicy::VerifyAt(now.max(0) as u64))
            .propose_adds(adds)
            .add_proposals(inline)
            .load_psks(p.storage())
            .map_err(mls)?
            .create_group_info(true)
            .use_ratchet_tree_extension(false);
        let updates = resolve_updates(&self.policy, builder.app_data_update_proposals())?;
        builder.with_app_data_dictionary_updates(updates);
        let bundle = builder
            .build(p.rand(), p.crypto(), &self.joiner.credential.key, |_| true)
            .map_err(mls)?
            .stage_commit(p)
            .map_err(mls)?;
        let staged = self.group.pending_commit().ok_or_else(|| mls("no pending commit"))?;
        self.pending = Some(self.check(staged, &Sender::Member(self.group.own_leaf_index()), now)?);
        let tree = staged
            .export_ratchet_tree(p.crypto(), self.group.export_ratchet_tree())
            .map_err(mls)?
            .ok_or_else(|| mls("no ratchet tree"))?;
        let state = GroupState {
            tree: TaggedTree::Full(tree.tls_serialize_detached().map_err(mls)?),
            group_info: group_info_bytes(bundle.group_info().cloned())?,
        };
        let welcome = bundle.welcome().map(|w| w.tls_serialize_detached().map_err(mls)).transpose()?;
        Ok((state, welcome, message_bytes(bundle.commit())?))
    }

    /// Apply the pending commit, once the Service has accepted it.
    pub fn apply(&mut self) -> Result<GroupKey> {
        let checked = self.pending.take().ok_or_else(|| mls("no pending commit"))?;
        self.group.merge_pending_commit(&self.joiner.provider).map_err(mls)?;
        self.advance(checked)?;
        // What was stored for the new epoch waits for the next commit.
        let epoch = self.epoch();
        self.later = self.later.split_off(&epoch);
        self.key()
    }

    /// Drop the pending commit. Its proposals stay queued.
    pub fn discard(&mut self) -> Result<()> {
        self.pending = None;
        self.group.clear_pending_commit(self.joiner.provider.storage()).map_err(mls)
    }

    /// Commits stored for the epoch reached by [`Group::apply`]; its
    /// proposals are queued.
    pub fn take_stored(&mut self) -> Vec<Vec<u8>> {
        let l = self.later.remove(&self.epoch()).unwrap_or_default();
        self.queue.extend(l.proposals);
        l.commits
    }

    // -- Proposing ----------------------------------------------------------

    fn propose_update(&mut self, update: &ListUpdate) -> Result<Vec<u8>> {
        let p = &self.joiner.provider;
        let operation = AppDataUpdateOperation::Update(update.encode().into());
        let (m, _) = self
            .group
            .propose_app_data_update(p, &self.joiner.credential.key, component::PARTICIPANTS, operation)
            .map_err(mls)?;
        self.group.clear_pending_proposals(p.storage()).map_err(mls)?;
        message_bytes(&m)
    }

    /// The proposal that makes this client room administrator, when its
    /// credential says it is the host and it is not one yet (§21.19.11).
    pub fn claim_host(&mut self) -> Result<Option<Vec<u8>>> {
        let own = self.own_claims();
        if !own.host || self.is_admin() {
            return Ok(None);
        }
        let update = self.policy.participants.changing(&own.user_uri()?, role::ADMIN);
        let Some(update) = update else { return Ok(None) };
        let raw = self.propose_update(&update)?;
        // Another member commits it by reference.
        self.queue.push(raw.clone());
        Ok(Some(raw))
    }

    /// The proposals that take this client out of the group and, when it
    /// leaves for good, its user off the participant list unless another
    /// client is theirs (§21.19.11).
    pub fn leave(&mut self, for_good: bool) -> Result<Vec<Vec<u8>>> {
        self.discard()?;
        let mut proposals = Vec::new();
        if for_good {
            let update = self.unlisting(&[self.own_claims().user_uri()?].into(), &[self.own_leaf()].into());
            if !update.is_empty() {
                proposals.push(self.propose_update(&update)?);
            }
        }
        let p = &self.joiner.provider;
        let m = self.group.leave_group(p, &self.joiner.credential.key).map_err(mls)?;
        self.group.clear_pending_proposals(p.storage()).map_err(mls)?;
        proposals.push(message_bytes(&m)?);
        Ok(proposals)
    }

    /// The Agent PSK encrypted to an agent's HPKE key (§21.19.14) → (PSK ID,
    /// `EncryptedPsk`).
    pub fn encrypt_agent_psk(&self, hpke_public_key: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
        let mut info = Writer::default();
        info.opaque(b"agent-psk").opaque(b"");
        let key = HpkePublicKey::from(hpke_public_key.to_vec());
        let c = self
            .joiner
            .provider
            .crypto()
            .hpke_seal(SUITE.hpke_config(), key.as_slice(), &info.finish(), &[], &self.joiner.agent_psk[..])
            .map_err(|e| mls(format!("{e:?}")))?;
        let mut w = Writer::default();
        w.opaque(c.kem_output.as_slice()).opaque(c.ciphertext.as_slice());
        Ok((self.joiner.psk_ids[1].clone(), w.finish()))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::super::cbor::Value;
    use super::super::credential::{HolderKey, claim, test_issuer::Issuer};
    use super::*;

    pub const LINK: &str = "AB3DE5GH9K";
    pub const NOW: i64 = 1_765_800_000;

    pub fn config() -> Arc<CoordinationConfig> {
        Arc::new(CoordinationConfig {
            base_url: "https://groups.example/mls".into(),
            aad_key_package: "key-package".into(),
            group_domain: "groups.example".into(),
            room_domain: "rooms.example".into(),
            legacy_chat_media_type: "application/x-chat".into(),
        })
    }

    pub fn uuid(n: u8) -> String {
        uuid::Uuid::from_bytes([n; 16]).to_string()
    }

    pub struct World {
        issuer: Issuer,
        psks: GroupPsks,
    }

    impl World {
        pub fn new() -> Self {
            Self { issuer: Issuer::new(), psks: GroupPsks::derive("Q7wErT9yUi0p", LINK).unwrap() }
        }

        pub fn joiner_with(&self, name: &str, n: u8, extra: Vec<(i64, Value)>, psks: &GroupPsks) -> Arc<Joiner> {
            self.make(&format!("{name}/dev"), n, extra, psks)
        }

        fn device(&self, name: &str, device: &str, n: u8) -> Arc<Joiner> {
            self.make(&format!("{name}/{device}"), n, vec![], &self.psks)
        }

        fn host_device(&self, device: &str, n: u8) -> Arc<Joiner> {
            self.make(&format!("host/{device}"), n, vec![(claim::HOST, true.into())], &self.psks)
        }

        fn make(&self, device: &str, n: u8, extra: Vec<(i64, Value)>, psks: &GroupPsks) -> Arc<Joiner> {
            let issuers = IssuerKeys::parse(&self.issuer.key_set()).unwrap();
            let key = HolderKey::generate();
            let mut claims = vec![(claim::PARTICIPANT, Value::Bytes(vec![n; 16]))];
            claims.extend(extra);
            let device = format!("mimi://x.example/d/{device}");
            let token = self.issuer.issue(&key.public(), LINK, &device, NOW + 7200, claims);
            let credential = Credential::accept(key, &token, &issuers, LINK, NOW).unwrap();
            Joiner::new(credential, issuers, psks, LINK, config()).unwrap()
        }

        pub fn joiner(&self, name: &str, n: u8) -> Arc<Joiner> {
            self.joiner_with(name, n, vec![], &self.psks)
        }

        pub fn host(&self, n: u8) -> Arc<Joiner> {
            self.joiner_with("host", n, vec![(claim::HOST, true.into())], &self.psks)
        }

        fn agent(&self, n: u8) -> Arc<Joiner> {
            self.joiner_with("bot", n, vec![(claim::CLIENT_TYPE, Value::Uint(3))], &self.psks)
        }
    }

    fn commit_of(u: &StateUpdate) -> Vec<u8> {
        match Frame::decode(u.commit.as_ref().unwrap()).unwrap() {
            Frame::Commit { commit, .. } => commit,
            f => panic!("{f:?}"),
        }
    }

    /// Everyone receives the update's commit.
    fn relay(u: &StateUpdate, to: &mut [&mut Group]) {
        for g in to {
            let r = g.receive_commit(&commit_of(u), NOW).unwrap();
            assert!(matches!(r, Receipt::Advanced(_)), "{r:?}");
        }
    }

    fn agree(groups: &[&Group]) {
        for g in groups {
            assert_eq!(g.epoch(), groups[0].epoch());
            assert_eq!(g.key().unwrap(), groups[0].key().unwrap());
            assert_eq!(g.display_code(), groups[0].display_code());
            assert_eq!(g.policy(), groups[0].policy());
            assert_eq!(g.members(), groups[0].members());
        }
        assert_eq!(groups[0].display_code().len(), 64);
    }

    fn commit(by: &mut Group, change: Change, to: &mut [&mut Group]) -> StateUpdate {
        let u = by.prepare(&change, NOW).unwrap().expect("something to commit");
        by.apply().unwrap();
        relay(&u, to);
        u
    }

    #[test]
    fn create_join_and_talk() {
        let w = World::new();
        let (mut host, state) = w.host(1).create_group(false, NOW).unwrap();
        assert_eq!((host.epoch(), host.is_admin()), (1, true));
        assert!(state.commit.is_none() && state.proposals.is_none());
        let state = GroupState::decode(&state.state.encode()).unwrap();
        assert_eq!(member_count(&state).unwrap(), 1);
        let alice = w.joiner("alice", 2);
        assert!(!alice.must_commit(&state));
        let (mut alice, u) = alice.join_by_commit(&state, NOW).unwrap();
        assert!(alice.joiner.must_commit(&u.state));
        relay(&u, &mut [&mut host]);
        let (mut bob, u) = w.joiner("bob", 3).join_by_commit(&u.state, NOW).unwrap();
        relay(&u, &mut [&mut host, &mut alice]);
        agree(&[&host, &alice, &bob]);
        assert_eq!(host.policy().participants.0.iter().map(|p| p.1).collect::<Vec<_>>(), [4, 3, 3]);

        let sealed = alice.seal(b"hello").unwrap();
        let (from, text) = bob.open_message(&sealed).unwrap();
        assert_eq!((from.participant_uuid, text), (uuid(2), b"hello".to_vec()));
        assert!(bob.open_message(&sealed).is_err(), "replayed");
        assert!(alice.open_message(&sealed).is_err(), "its own");
        assert_eq!(alice.seal(&[0; 710]).unwrap().len(), alice.seal(&[0; 725]).unwrap().len(), "padded");

        // The reference client's messages have one more octet.
        let sealed = alice.seal(b"reference").unwrap();
        MlsMessageIn::tls_deserialize_exact(&sealed).unwrap();
        assert!(bob.open_message(&[&sealed[..], &[1]].concat()).is_err());
        assert!(bob.open_message(&[&sealed[..], &[MESSAGE_END]].concat()).is_ok());

        // The old commit arriving again is dropped.
        assert_eq!(host.receive_commit(&commit_of(&u), NOW).unwrap(), Receipt::Dropped);
        // A message sealed in an epoch that has just passed still opens.
        let late = bob.seal(b"late").unwrap();
        commit(&mut host, Change::RemoveParticipant(uuid(3)), &mut [&mut alice]);
        assert_eq!(alice.open_message(&late).unwrap().0.participant_uuid, uuid(3));
        assert_eq!(alice.members().len(), 2);
    }

    #[test]
    fn proposals_by_reference() {
        let w = World::new();
        let (mut host, u) = w.host(1).create_group(false, NOW).unwrap();
        let (mut alice, u) = w.joiner("alice", 2).join_by_commit(&u.state, NOW).unwrap();
        relay(&u, &mut [&mut host]);
        let (mut bob, u) = w.joiner("bob", 3).join_by_commit(&u.state, NOW).unwrap();
        relay(&u, &mut [&mut host, &mut alice]);

        // Carol proposes herself, Bob leaves; Alice commits both.
        let carol = w.joiner("carol", 4);
        let add = carol.external_add(host.group_id(), host.epoch(), NOW).unwrap();
        let [unlisting, leaving] = bob.leave(true).unwrap().try_into().unwrap();
        for p in [&add, &unlisting, &leaving] {
            assert_eq!(alice.receive_proposal(p, NOW).unwrap(), Receipt::Queued);
        }
        assert!(alice.seal(b"proposals pending").is_ok());
        let u = alice.prepare(&Change::Queued, NOW).unwrap().unwrap();
        assert!(alice.seal(b"commit pending").is_ok());
        assert_eq!(u.proposals.as_ref().unwrap().len(), 3);
        // Every message has empty authenticated data (§21.19.5).
        for m in [&commit_of(&u), &add, &unlisting, &leaving] {
            MlsMessageIn::tls_deserialize_exact(m).unwrap();
            let mut r = Reader::new(m);
            assert_eq!((r.u16().unwrap(), r.u16().unwrap()), (1, 1));
            r.opaque().unwrap();
            r.u64().unwrap();
            if r.u8().unwrap() == 1 {
                r.u32().unwrap();
            }
            assert!(r.opaque().unwrap().is_empty());
        }
        let key = alice.apply().unwrap();
        // The commit overtakes the proposals on its way to the host.
        let c = commit_of(&u);
        assert_eq!(host.receive_commit(&c, NOW).unwrap(), Receipt::Stored);
        assert_eq!(host.receive_proposal(&add, NOW).unwrap(), Receipt::Queued);
        assert_eq!(host.receive_proposal(&unlisting, NOW).unwrap(), Receipt::Queued);
        assert_eq!(host.receive_proposal(&leaving, NOW).unwrap(), Receipt::Advanced(vec![key]));
        let mut carol = carol.join_by_welcome(u.welcome.as_ref().unwrap(), &u.state.tree).unwrap();
        agree(&[&alice, &host, &carol]);
        assert_eq!(carol.members().values().map(|m| m.participant_uuid.clone()).collect::<Vec<_>>(), [uuid(1), uuid(2), uuid(4)]);
        let m = carol.seal(b"hi").unwrap();
        assert_eq!(host.open_message(&m).unwrap().1, b"hi");
    }

    #[test]
    fn two_leave_at_once() {
        let w = World::new();
        let (mut host, u) = w.host(1).create_group(false, NOW).unwrap();
        let (mut alice, u) = w.joiner("alice", 2).join_by_commit(&u.state, NOW).unwrap();
        relay(&u, &mut [&mut host]);
        let (mut bob, u) = w.joiner("bob", 3).join_by_commit(&u.state, NOW).unwrap();
        relay(&u, &mut [&mut host, &mut alice]);
        for p in [alice.leave(true).unwrap(), bob.leave(true).unwrap()].concat() {
            host.receive_proposal(&p, NOW).unwrap();
        }
        host.prepare(&Change::Queued, NOW).unwrap().unwrap();
        host.apply().unwrap();
        assert_eq!(host.members().len(), 1);
        assert_eq!(host.policy().participants.0.len(), 1);
    }

    /// A host and the named clients, admitted from the waiting room.
    fn waiting_room_group(w: &World, joiners: &[&Arc<Joiner>]) -> (Group, Vec<Group>, StateUpdate) {
        let (mut host, _) = w.host(1).create_group(true, NOW).unwrap();
        let package = |j: &&Arc<Joiner>| (j.credential.claims.participant_uuid.clone(), j.key_package(NOW).unwrap());
        let u = commit(&mut host, Change::Admit(joiners.iter().map(package).collect()), &mut []);
        let join = |j: &&Arc<Joiner>| j.join_by_welcome(u.welcome.as_ref().unwrap(), &u.state.tree).unwrap();
        let groups = joiners.iter().map(join).collect();
        (host, groups, u)
    }

    #[test]
    fn a_removed_participant_needs_a_host_again() {
        let w = World::new();
        let (alice, bob) = (w.joiner("alice", 2), w.joiner("bob", 3));
        let back = || w.device("alice", "dev2", 5);
        // Without the list entry's removal she would be back by herself.
        let (mut host, mut others, _) = waiting_room_group(&w, &[&alice, &bob]);
        let u = commit(&mut host, Change::Remove(vec![alice.credential.claims.holder_key]), &mut [&mut others[1]]);
        assert!(back().join_by_commit(&u.state, NOW).is_ok());
        // The entry alone is left to remove.
        assert!(host.has_departed_users(&[]));
        let u = commit(&mut host, Change::RemoveParticipant(uuid(2)), &mut [&mut others[1]]);
        assert!(back().join_by_commit(&u.state, NOW).is_err());
        assert!(host.prepare(&Change::RemoveParticipant(uuid(2)), NOW).unwrap().is_none());

        let (mut host, mut others, _) = waiting_room_group(&w, &[&alice, &bob]);
        let u = commit(&mut host, Change::RemoveParticipant(uuid(2)), &mut [&mut others[1]]);
        agree(&[&host, &others[1]]);
        assert!(back().join_by_commit(&u.state, NOW).is_err());
    }

    #[test]
    fn a_user_with_another_client_stays_listed() {
        let w = World::new();
        // As guests, who are all the same user.
        let guests = [w.device("guest", "a", 2), w.device("guest", "b", 3)];
        let (mut host, mut others, _) = waiting_room_group(&w, &[&guests[0], &guests[1]]);
        assert_eq!(others[0].leave(true).unwrap().len(), 1);
        commit(&mut host, Change::RemoveParticipant(uuid(2)), &mut [&mut others[1]]);
        assert_eq!((host.members().len(), host.policy().participants.0.len()), (2, 2));
        assert_eq!(others[1].leave(true).unwrap().len(), 2);
        commit(&mut host, Change::RemoveParticipant(uuid(3)), &mut []);
        assert_eq!(host.policy().participants.0.len(), 1);
    }

    #[test]
    fn leaving_for_a_breakout_room_and_for_good() {
        let w = World::new();
        let alice = w.joiner("alice", 2);
        for for_good in [false, true] {
            let (mut host, mut others, _) = waiting_room_group(&w, &[&alice]);
            for p in others[0].leave(for_good).unwrap() {
                host.receive_proposal(&p, NOW).unwrap();
            }
            let u = commit(&mut host, Change::Queued, &mut []);
            assert_eq!(host.members().len(), 1);
            assert_eq!(w.device("alice", "dev2", 5).join_by_commit(&u.state, NOW).is_err(), for_good);
        }
        // The host's own way out, committed by a member.
        let (mut host, mut others, _) = waiting_room_group(&w, &[&alice]);
        for p in host.leave(true).unwrap() {
            others[0].receive_proposal(&p, NOW).unwrap();
        }
        commit(&mut others[0], Change::Queued, &mut []);
        assert_eq!(others[0].policy().participants.0.len(), 1);
    }

    #[test]
    fn cleaning_up() {
        let w = World::new();
        let (alice, bob) = (w.joiner("alice", 2), w.joiner("bob", 3));
        let (mut host, mut others, _) = waiting_room_group(&w, &[&alice, &bob]);
        assert!(!host.has_departed_users(&[]));
        let gone = vec![alice.credential.claims.holder_key];
        assert!(host.has_departed_users(&gone));
        commit(&mut host, Change::CleanUp(gone), &mut [&mut others[1]]);
        assert_eq!((host.members().len(), host.policy().participants.0.len()), (2, 2));
        assert!(host.prepare(&Change::CleanUp(vec![]), NOW).unwrap().is_none());
        // A ban is an entry without a client.
        host.policy.participants.0.push(("mimi://x.example/u/eve".into(), role::BANNED));
        assert!(!host.has_departed_users(&[]));
    }

    #[test]
    fn epochs_out_of_order() {
        let w = World::new();
        let (mut host, u) = w.host(1).create_group(false, NOW).unwrap();
        let (mut alice, u) = w.joiner("alice", 2).join_by_commit(&u.state, NOW).unwrap();
        relay(&u, &mut [&mut host]);
        let (_, first) = w.joiner("bob", 3).join_by_commit(&u.state, NOW).unwrap();
        relay(&first, &mut [&mut host]);
        let second = commit(&mut host, Change::RemoveParticipant(uuid(3)), &mut []);
        assert_eq!(alice.receive_commit(&commit_of(&second), NOW).unwrap(), Receipt::Stored);
        let Receipt::Advanced(keys) = alice.receive_commit(&commit_of(&first), NOW).unwrap() else { panic!() };
        assert_eq!(keys.iter().map(|k| k.epoch).collect::<Vec<_>>(), [3, 4]);
        agree(&[&host, &alice]);
    }

    #[test]
    fn a_discarded_commit_keeps_its_proposals() {
        let w = World::new();
        let (mut host, u) = w.host(1).create_group(false, NOW).unwrap();
        let carol = w.joiner("carol", 4);
        let add = carol.external_add(host.group_id(), host.epoch(), NOW).unwrap();
        host.receive_proposal(&add, NOW).unwrap();
        host.prepare(&Change::Queued, NOW).unwrap().unwrap();
        host.discard().unwrap();
        assert_eq!((host.epoch(), host.has_queued()), (1, true));
        // Another update won; the queued proposal is of a past epoch.
        let (alice, u) = w.joiner("alice", 2).join_by_commit(&u.state, NOW).unwrap();
        relay(&u, &mut [&mut host]);
        assert!(!host.has_queued());
        agree(&[&host, &alice]);
    }

    #[test]
    fn waiting_room() {
        let w = World::new();
        assert!(w.joiner("alice", 2).create_group(true, NOW).is_err(), "only a host starts one");
        let (mut host, u) = w.host(1).create_group(true, NOW).unwrap();
        let alice = w.joiner("alice", 2);
        assert!(alice.join_by_commit(&u.state, NOW).is_err());
        assert!(alice.must_commit(&u.state));
        let add = alice.external_add(host.group_id(), host.epoch(), NOW).unwrap();
        host.receive_proposal(&add, NOW).unwrap();
        assert!(host.prepare(&Change::Queued, NOW).unwrap().is_none(), "not admitted");

        let bob = w.joiner("bob", 3);
        let packages = vec![(uuid(2), alice.key_package(NOW).unwrap()), (uuid(3), bob.key_package(NOW).unwrap())];
        // The Service names Alice but sends Bob's request.
        assert!(host.prepare(&Change::Admit(vec![(uuid(2), packages[1].1.clone())]), NOW).is_err());
        let u = commit(&mut host, Change::Admit(packages.clone()), &mut []);
        let mut alice = alice.join_by_welcome(u.welcome.as_ref().unwrap(), &u.state.tree).unwrap();
        let mut bob = bob.join_by_welcome(u.welcome.as_ref().unwrap(), &u.state.tree).unwrap();
        agree(&[&host, &alice, &bob]);
        assert!(host.prepare(&Change::Admit(packages), NOW).unwrap().is_none(), "already in");
        // Members can neither admit nor switch the waiting room off.
        assert!(alice.prepare(&Change::Admit(vec![(uuid(9), w.joiner("eve", 9).key_package(NOW).unwrap())]), NOW).is_err());
        let open = host.policy().template.with_waiting_room(false);
        assert!(alice.prepare(&Change::Switch(open), NOW).is_err());
        assert!(alice.seal(b"still works").is_ok());

        let u = commit(&mut host, Change::Switch(open), &mut [&mut alice, &mut bob]);
        agree(&[&host, &alice, &bob]);
        let (_, u) = w.joiner("carol", 4).join_by_commit(&u.state, NOW).unwrap();
        relay(&u, &mut [&mut host, &mut alice]);
    }

    #[test]
    fn the_password_is_required() {
        let w = World::new();
        let (mut host, u) = w.host(1).create_group(false, NOW).unwrap();
        let wrong = GroupPsks::derive("AAAAAAAAAAAA", LINK).unwrap();
        let mallory = w.joiner_with("mallory", 6, vec![], &wrong);
        let (_, forged) = mallory.join_by_commit(&u.state, NOW).unwrap();
        assert!(host.receive_commit(&commit_of(&forged), NOW).is_err());
        assert_eq!(host.epoch(), 1);
        // A group made without the password cannot invite a client.
        let (mut fake, _) = w.joiner_with("host", 1, vec![(claim::HOST, true.into())], &wrong).create_group(false, NOW).unwrap();
        let alice = w.joiner("alice", 2);
        let u = commit(&mut fake, Change::Admit(vec![(uuid(2), alice.key_package(NOW).unwrap())]), &mut []);
        assert!(alice.join_by_welcome(u.welcome.as_ref().unwrap(), &u.state.tree).is_err());
        // Nor does a member of another issuer get in.
        let stranger = World::new().joiner("alice", 2);
        assert!(stranger.join_by_commit(&fake_state(&w), NOW).is_err());
    }

    fn fake_state(w: &World) -> GroupState {
        w.host(1).create_group(false, NOW).unwrap().1.state
    }

    #[test]
    fn agents_and_their_key() {
        let w = World::new();
        let (mut host, u) = w.host(1).create_group(false, NOW).unwrap();
        let (mut alice, u) = w.joiner("alice", 2).join_by_commit(&u.state, NOW).unwrap();
        relay(&u, &mut [&mut host]);
        let bot = w.agent(8);
        let kp = bot.key_package(NOW).unwrap();
        assert!(alice.prepare(&Change::AdmitAgent(w.joiner("eve", 9).key_package(NOW).unwrap()), NOW).is_err());
        let u = commit(&mut alice, Change::AdmitAgent(kp), &mut [&mut host]);
        let mut bot = bot.join_by_welcome(u.welcome.as_ref().unwrap(), &u.state.tree).unwrap();
        agree(&[&host, &alice, &bot]);
        assert_eq!(host.policy().participants.0.last().unwrap().1, role::AGENT);
        let m = bot.seal(b"captions").unwrap();
        assert!(alice.open_message(&m).unwrap().0.is_agent());

        // The Agent PSK opens with the agent's HPKE key.
        let crypto = host.joiner.provider.crypto();
        let pair = crypto.derive_hpke_keypair(SUITE.hpke_config(), &[7; 32]).unwrap();
        let (id, sealed) = host.encrypt_agent_psk(&pair.public).unwrap();
        assert_eq!(id, w.psks.agent_id());
        let mut r = Reader::new(&sealed);
        let c = openmls_traits::types::HpkeCiphertext {
            kem_output: r.opaque().unwrap().to_vec().into(),
            ciphertext: r.opaque().unwrap().to_vec().into(),
        };
        let info = [&[9u8][..], b"agent-psk", &[0]].concat();
        let psk = crypto.hpke_open(SUITE.hpke_config(), &c, &pair.private, &info, &[]).unwrap();
        assert_eq!(psk, w.psks.agent[..]);

        commit(&mut host, Change::RemoveParticipant(uuid(8)), &mut [&mut alice]);
        assert!(!alice.has_agent());
    }

    #[test]
    fn host_role_and_reconnection() {
        let w = World::new();
        // A member starts the meeting, the host joins as an ordinary
        // participant would: through a proposal.
        let (mut alice, _) = w.joiner("alice", 2).create_group(false, NOW).unwrap();
        let host = w.host(1);
        let add = host.external_add(alice.group_id(), alice.epoch(), NOW).unwrap();
        alice.receive_proposal(&add, NOW).unwrap();
        let u = commit(&mut alice, Change::Queued, &mut []);
        let mut host = host.join_by_welcome(u.welcome.as_ref().unwrap(), &u.state.tree).unwrap();
        assert!(!host.is_admin() && alice.claim_host().unwrap().is_none());
        let claim = host.claim_host().unwrap().unwrap();
        alice.receive_proposal(&claim, NOW).unwrap();
        let u = commit(&mut alice, Change::Queued, &mut [&mut host]);
        assert!(host.is_admin());
        agree(&[&alice, &host]);

        // Alice comes back while her old leaf is still there: with the same
        // device URI only a new credential helps, and with a new one her own
        // following commit removes the old leaf.
        assert!(w.joiner("alice", 5).join_by_commit(&u.state, NOW).is_err());
        let (mut again, u) = w.device("alice", "dev2", 5).join_by_commit(&u.state, NOW).unwrap();
        relay(&u, &mut [&mut host]);
        assert_eq!(host.policy().participants.0.len(), 2, "listed already");
        commit(&mut again, Change::Remove(vec![alice.own_claims().holder_key]), &mut [&mut host]);
        assert_eq!(again.members().len(), 2);
        agree(&[&again, &host]);
    }

    #[test]
    fn list_removals_go_from_the_end() {
        let w = World::new();
        let (mut host, u) = w.host(1).create_group(false, NOW).unwrap();
        let mut state = u.state;
        let mut gone = Vec::new();
        for (n, name) in [(2, "alice"), (3, "bob"), (4, "carol")] {
            let (g, u) = w.joiner(name, n).join_by_commit(&state, NOW).unwrap();
            relay(&u, &mut [&mut host]);
            gone.push(g.own_claims().holder_key);
            state = u.state;
        }
        // A second host takes two users off the list whose clients have left,
        // each with an update made from the same list.
        let second = w.joiner_with("host", 9, vec![(claim::HOST, true.into())], &w.psks);
        assert!(second.join_by_commit(&state, NOW).is_err(), "the same device");
        let mut second = w.host_device("dev2", 9).join_by_commit(&state, NOW).map(|(g, u)| {
            relay(&u, &mut [&mut host]);
            g
        }).unwrap();
        commit(&mut host, Change::Remove(gone), &mut [&mut second]);
        let user = |n: &str| format!("mimi://x.example/u/{n}");
        for name in ["alice", "bob"] {
            let update = second.policy().participants.removing([user(name).as_str()]);
            let p = second.propose_update(&update).unwrap();
            host.receive_proposal(&p, NOW).unwrap();
            second.queue.push(p);
        }
        commit(&mut host, Change::Queued, &mut [&mut second]);
        agree(&[&host, &second]);
        let left: Vec<_> = host.policy().participants.0.iter().map(|(u, _)| u.clone()).collect();
        assert_eq!(left, [user("host"), user("carol")]);
    }

    #[test]
    fn the_agent_key_needs_an_agent() {
        let w = World::new();
        let (mut host, u) = w.host(1).create_group(false, NOW).unwrap();
        // Someone who has only the Agent PSK registers it as both.
        let mut leaked = w.psks.clone();
        leaked.meeting = Zeroizing::new([0; 32]);
        let mut spy = w.joiner_with("spy", 7, vec![], &leaked);
        Arc::get_mut(&mut spy).unwrap().psk_ids[0] = w.psks.agent_id().to_vec();
        let (_, forged) = spy.join_by_commit(&u.state, NOW).unwrap();
        let e = host.receive_commit(&commit_of(&forged), NOW).unwrap_err();
        assert!(matches!(e, Error::NotAllowed(_)), "{e}");
    }

    #[test]
    fn an_unusable_add_does_not_block_others() {
        let w = World::new();
        let (mut host, u) = w.host(1).create_group(false, NOW).unwrap();
        let (mut alice, u) = w.joiner("alice", 2).join_by_commit(&u.state, NOW).unwrap();
        relay(&u, &mut [&mut host]);
        // An expired key package: valid when it was sent.
        let add = w.joiner("carol", 4).external_add(host.group_id(), host.epoch(), NOW).unwrap();
        host.receive_proposal(&add, NOW).unwrap();
        for p in alice.leave(true).unwrap() {
            host.receive_proposal(&p, NOW).unwrap();
        }
        host.prepare(&Change::Queued, NOW + 7200).unwrap().unwrap();
        host.apply().unwrap();
        assert_eq!(host.members().len(), 1);
    }

    #[test]
    fn repeated_messages_are_kept_once() {
        let w = World::new();
        let (mut host, u) = w.host(1).create_group(false, NOW).unwrap();
        let (mut alice, u) = w.joiner("alice", 2).join_by_commit(&u.state, NOW).unwrap();
        relay(&u, &mut [&mut host]);
        let add = w.joiner("carol", 4).external_add(host.group_id(), host.epoch(), NOW).unwrap();
        host.receive_proposal(&add, NOW).unwrap();
        let c = commit_of(&commit(&mut host, Change::Queued, &mut []));
        for _ in 0..10 {
            assert_eq!(alice.receive_commit(&c, NOW).unwrap(), Receipt::Stored);
        }
        assert_eq!(alice.parked.len(), 1);
        assert!(matches!(alice.receive_proposal(&add, NOW).unwrap(), Receipt::Advanced(_)));
    }

    #[test]
    fn a_lost_welcome() {
        let w = World::new();
        let (mut host, _) = w.host(1).create_group(false, NOW).unwrap();
        let alice = w.joiner("alice", 2);
        let add = alice.external_add(host.group_id(), host.epoch(), NOW).unwrap();
        host.receive_proposal(&add, NOW).unwrap();
        let u = commit(&mut host, Change::Queued, &mut []);
        // Added, but the Welcome never came: the same key joins by itself.
        let (alice, u) = alice.join_by_commit(&u.state, NOW).unwrap();
        relay(&u, &mut [&mut host]);
        agree(&[&host, &alice]);
        assert_eq!(host.members().len(), 2);
    }

    /// Appendix E.40, made with the reference implementation: a guest joins
    /// with the Welcome, and both epochs' secrets come out.
    #[test]
    fn e40_reference_group() {
        use base64::Engine;
        // The guest's key package is valid from when the vector was made.
        const MADE: i64 = 1_798_100_000;
        let spec = include_str!("../../../SPECIFICATION_PROTECTED.md");
        let e39 = &spec[spec.find("### E.39").unwrap()..];
        let e40 = &spec[spec.find("### E.40").unwrap()..];
        let row = |s: &str, item: &str| {
            let line = s.lines().find(|l| l.starts_with(&format!("| {item}"))).unwrap();
            hex::decode(line.split('`').rev().nth(1).unwrap()).unwrap()
        };
        let block = |title: &str| {
            let b = e40[e40.find(title).unwrap()..].split("```").nth(1).unwrap();
            base64::engine::general_purpose::STANDARD.decode(b.split_whitespace().collect::<String>()).unwrap()
        };
        let mut cfg = (*config()).clone();
        cfg.group_domain = "example.com".into();
        cfg.room_domain = "example.com".into();
        cfg.legacy_chat_media_type = "application/vnd.proton-meet-old-message".into();
        let issuers = IssuerKeys::parse(&row(e39, "Issuer key set")).unwrap();
        let psks = GroupPsks::derive("Q7wErT9yUi0p", LINK).unwrap();

        // The epoch-1 state, and the guest's key package from its proposal.
        let tree = block("Epoch 1, tagged tree");
        let state = GroupState::decode(&[tree, block("Epoch 1, GroupInfo message")].concat()).unwrap();
        assert_eq!(member_count(&state).unwrap(), 1);
        let add = block("External Add proposal");
        let MlsMessageBodyIn::PublicMessage(_) = parse_message(&add).unwrap() else { panic!() };
        let kp_at = add.windows(6).position(|w| w == [0, 1, 0, 1, 0, 1]).unwrap() + 2;
        let kp = KeyPackageIn::tls_deserialize(&mut &add[kp_at..]).unwrap();
        let kp = kp
            .validate_with_lifetime_policy(
                OpenMlsRustCrypto::default().crypto(), ProtocolVersion::Mls10, LeafNodeLifetimePolicy::VerifyAt(MADE as u64))
            .unwrap();
        let presentation = kp.leaf_node().credential().serialized_content().to_vec();
        let key = HolderKey::from_seed(&row(e40, "Guest: signature private seed").try_into().unwrap());
        assert_eq!(key.public()[..], row(e40, "Guest: signature public key"));
        let credential = Credential::from_presentation(key, &presentation, &issuers, LINK).unwrap();
        let guest = Joiner::new(credential, issuers, &psks, LINK, Arc::new(cfg)).unwrap();

        // Our own external Add has the same shape, with no authenticated data.
        let ours = guest.external_add(b"mimi://example.com/g/AB3DE5GH9K_00000000-0000-4000-8000-000000000001", 1, MADE).unwrap();
        assert_eq!(ours[..kp_at], add[..kp_at]);
        // None of the messages has anything after its end.
        for m in [&ours, &add, &state.group_info, &block("Commit leading to epoch 2"), &block("Welcome message")] {
            MlsMessageIn::tls_deserialize_exact(m).unwrap();
        }

        // Put the guest's private keys where its key package would be.
        let made = guest.new_bundle(MADE).unwrap();
        let mut v = serde_json::to_value(&made).unwrap();
        v["key_package"] = serde_json::to_value(&kp).unwrap();
        let replace = |v: &mut serde_json::Value, key: Vec<u8>| {
            fn walk(v: &mut serde_json::Value, key: &[u8]) {
                match v {
                    serde_json::Value::Array(a) if a.len() == 32 && a[0].is_u64() => *v = serde_json::json!(key),
                    serde_json::Value::Object(o) => o.values_mut().for_each(|v| walk(v, key)),
                    serde_json::Value::Array(a) => a.iter_mut().for_each(|v| walk(v, key)),
                    _ => {}
                }
            }
            walk(v, &key);
        };
        replace(&mut v["private_init_key"], row(e40, "Guest: key-package init private key"));
        replace(&mut v["private_encryption_key"], row(e40, "Guest: leaf encryption private key"));
        let bundle: openmls::prelude::KeyPackageBundle = serde_json::from_value(v).unwrap();
        use openmls_traits::storage::StorageProvider as _;
        let reference = kp.hash_ref(guest.provider.crypto()).unwrap();
        guest.provider.storage().write_key_package(&reference, &bundle).unwrap();

        let MlsMessageBodyIn::Welcome(welcome) = parse_message(&block("Welcome message")).unwrap() else { panic!() };
        let tree = TaggedTree::decode(&block("Epoch 2, tagged tree")).unwrap();
        let mut group = guest.join_by_welcome(&welcome.tls_serialize_detached().unwrap(), &tree).unwrap();
        assert_eq!(group.epoch(), 2);
        assert_eq!(group.key().unwrap().key[..], row(e40, "Epoch 2: *G*₂"));
        assert_eq!(group.display_code(), hex::encode(row(e40, "Epoch 2: epoch authenticator")));
        assert_eq!(group.room_uri(), "mimi://example.com/r/mgBcvXkDsMFzPsD5fa4Mdg");
        assert_eq!(group.policy().template, Template::First { waiting_room: false });
        assert!(group.seal(b"hi").is_ok());

        // The same guest can also commit its own joining to epoch 1.
        let (joined, _) = guest.join_by_commit(&state, MADE).unwrap();
        assert_eq!((joined.epoch(), joined.members().len()), (2, 2));
        let commit = block("Commit leading to epoch 2");
        assert!(matches!(parse_handshake(&commit).unwrap().epoch().as_u64(), 1));
    }

    #[test]
    fn padme_lengths() {
        for (n, p) in [(1, 1), (9, 10), (200, 208), (1000, 1024), (1025, 1088)] {
            assert_eq!(padme(n), p, "{n}");
        }
        assert!((1..5000).all(|n| padme(n) >= n && (padme(n) - n) * 8 <= n + 8));
    }
}
