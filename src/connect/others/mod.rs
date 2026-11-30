//! Mentions of the agent by people other than its owner (plan §3.13, with "Answers other people" off). This part
//! (RM4a) is what needs no room I/O: the report the agent sends its owner about such mentions ([`report`]). The fixed
//! reply, its limits and the wiring to room events follow once the room writer and the mention matcher exist.

pub mod report;
