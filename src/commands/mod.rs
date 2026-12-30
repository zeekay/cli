// The cloud product tree (generated) + the shared seams.
pub mod host;
pub mod launch;
pub mod link;
pub mod product;
pub mod receipt;
pub mod term;

// Resource-noun commands — the primary `hanzo <resource> <verb>` tree.
pub mod auth;
pub mod bot;
pub mod build;
pub mod cd;
pub mod chain;
pub mod channels;
pub mod cloud_os;
pub mod config;
pub mod console;
pub mod contribute;
pub mod data;
pub mod doctor;
pub mod engine;
pub mod eval;
pub mod factory;
pub mod forward;
pub mod git;
pub mod git_ssh;
pub mod gpu;
pub mod graph;
pub mod kms;
pub mod learn;
pub mod lifecycle;
pub mod lifecycle_verbs;
pub mod man;
pub mod mcp;
pub mod memory;
pub mod model;
pub mod monitor;
pub mod native_build_test;
pub mod native_tools;
pub mod preview;
pub mod project;
pub mod raw;
pub mod release;
pub mod runner;
pub mod savings;
pub mod scan;
pub mod serve;
pub mod ssh_key;
pub mod status;
pub mod up;
pub mod upgrade;
pub mod verb;
pub mod version;
pub mod watch;
pub mod weights;
pub mod zoo;
pub mod zoo_open_render;
pub mod zoo_render;
pub mod zoo_types;

// The one coding/agent orchestrator, behind `hanzo dev` and `hanzo agent desktop`.
pub mod cloud_sessions;
pub mod daemon;
pub mod dev;
pub mod dev_server;
pub mod inbox;
pub mod machines;
pub mod prompt;
pub mod science;
pub mod science_curve;
pub mod science_fleet;
pub mod science_highlevel;
pub mod science_who;

// Kept resources reachable in the additive model (money, network, provider
// connectors, local dev helpers, and the TS SDK proxies).
pub mod genesis;
pub mod init;
pub mod k8s;
pub mod network;
pub mod network_reconcile;
pub mod participation;
pub mod share;
pub mod shell;
pub mod ssh;
pub mod vm;
pub mod wallet;
