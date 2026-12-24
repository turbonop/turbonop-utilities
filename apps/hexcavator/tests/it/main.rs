//! The integration tests, as one binary (one link, not one per file):
//! each module was a file of its own.

use turbonop_global_alloc as _;

mod at;
mod coherence;
mod common;
mod completions;

mod about;
mod batch;
mod bitcode;
mod bytecode;
mod bytecode_dump;
mod data;
mod debugmap;
mod deps;
mod deps_dotnet;
mod deps_dynamic;
mod deps_graphs;
mod deps_process;
mod deps_run;
mod diff;
mod dwarf;
mod export;
mod four_formats;
mod info;
mod init;
mod json_convention;
mod layers;
mod licenses;
mod lines;
mod linkmap;
mod ltcg;
mod managed;
mod mcp;
mod mingw;
mod part;
mod pdb;
mod readobj;
mod refs;
mod relocations;
mod resources;
mod rust_programs;
mod security;
mod self_contained;
mod serve;
mod signature;
mod size;
mod snapshot;
mod stripped;
mod symbol_server;
mod symbolize;
mod symbols;
mod targets;
mod types;
mod vtables;
mod whole_lists;
