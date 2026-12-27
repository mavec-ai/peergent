use std::{fmt, str::FromStr};

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::error::CoreError;

/// A capability that a relationship may grant to a peer's agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Capability {
    ChatSend,
    ChatReadHistory,
    FileShare,
    CalendarFreebusyRead,
    SpaceView,
    SpaceUse,
    SpaceEdit,
    SpaceGrant,
    MemoryRead,
    TaskPropose,
}

impl Capability {
    /// Every capability known to protocol version 1.
    pub const ALL: [Capability; 10] = [
        Capability::ChatSend,
        Capability::ChatReadHistory,
        Capability::FileShare,
        Capability::CalendarFreebusyRead,
        Capability::SpaceView,
        Capability::SpaceUse,
        Capability::SpaceEdit,
        Capability::SpaceGrant,
        Capability::MemoryRead,
        Capability::TaskPropose,
    ];

    /// Wire name, e.g. `chat.send`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Capability::ChatSend => "chat.send",
            Capability::ChatReadHistory => "chat.read_history",
            Capability::FileShare => "file.share",
            Capability::CalendarFreebusyRead => "calendar.freebusy.read",
            Capability::SpaceView => "space.view",
            Capability::SpaceUse => "space.use",
            Capability::SpaceEdit => "space.edit",
            Capability::SpaceGrant => "space.grant",
            Capability::MemoryRead => "memory.read",
            Capability::TaskPropose => "task.propose",
        }
    }

    /// True for capabilities scoped to a shared Space.
    pub const fn is_space_capability(self) -> bool {
        matches!(
            self,
            Capability::SpaceView
                | Capability::SpaceUse
                | Capability::SpaceEdit
                | Capability::SpaceGrant
        )
    }
}

impl fmt::Display for Capability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Capability {
    type Err = CoreError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "chat.send" => Ok(Capability::ChatSend),
            "chat.read_history" => Ok(Capability::ChatReadHistory),
            "file.share" => Ok(Capability::FileShare),
            "calendar.freebusy.read" => Ok(Capability::CalendarFreebusyRead),
            "space.view" => Ok(Capability::SpaceView),
            "space.use" => Ok(Capability::SpaceUse),
            "space.edit" => Ok(Capability::SpaceEdit),
            "space.grant" => Ok(Capability::SpaceGrant),
            "memory.read" => Ok(Capability::MemoryRead),
            "task.propose" => Ok(Capability::TaskPropose),
            other => Err(CoreError::InvalidCapability(other.to_string())),
        }
    }
}

impl Serialize for Capability {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for Capability {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Capability::from_str(&raw).map_err(serde::de::Error::custom)
    }
}
