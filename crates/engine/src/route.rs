use crate::Error;
use std::str::FromStr;

/// Fixed measurement destinations. Regional routes pair Hetzner downloads with
/// verified LibreSpeed `empty.php` upload endpoints.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Route {
    #[default]
    Cloudflare,
    Hillsboro,
    Ashburn,
    Nuremberg,
    Helsinki,
    Singapore,
    Falkenstein,
}

impl Route {
    pub const ALL: [Self; 7] = [
        Self::Cloudflare,
        Self::Hillsboro,
        Self::Ashburn,
        Self::Nuremberg,
        Self::Helsinki,
        Self::Singapore,
        Self::Falkenstein,
    ];

    pub fn id(self) -> &'static str {
        match self {
            Self::Cloudflare => "cloudflare",
            Self::Hillsboro => "hil",
            Self::Ashburn => "ash",
            Self::Nuremberg => "nbg1",
            Self::Helsinki => "hel1",
            Self::Singapore => "sin",
            Self::Falkenstein => "fsn1",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Cloudflare => "Cloudflare",
            Self::Hillsboro => "Hillsboro, OR",
            Self::Ashburn => "Ashburn, VA",
            Self::Nuremberg => "Nuremberg, DE",
            Self::Helsinki => "Helsinki, FI",
            Self::Singapore => "Singapore",
            Self::Falkenstein => "Falkenstein, DE",
        }
    }

    pub(super) fn download_origin(self) -> &'static str {
        match self {
            Self::Cloudflare => "https://speed.cloudflare.com",
            Self::Hillsboro => "https://hil-speed.hetzner.com",
            Self::Ashburn => "https://ash-speed.hetzner.com",
            Self::Nuremberg => "https://nbg1-speed.hetzner.com",
            Self::Helsinki => "https://hel1-speed.hetzner.com",
            Self::Singapore => "https://sin-speed.hetzner.com",
            Self::Falkenstein => "https://fsn1-speed.hetzner.com",
        }
    }

    pub(super) fn upload_origin(self) -> &'static str {
        match self {
            Self::Cloudflare => self.download_origin(),
            Self::Hillsboro => "https://laxspeed.sharktech.net",
            Self::Ashburn => "https://chispeed.sharktech.net",
            Self::Nuremberg | Self::Falkenstein => "https://speedtest.cesnet.cz",
            Self::Helsinki => "https://amsspeed.sharktech.net",
            Self::Singapore => "https://librespeed.a573.net",
        }
    }

    pub(super) fn upload_path(self) -> &'static str {
        match self {
            Self::Cloudflare => "/__up",
            _ => "/backend/empty.php",
        }
    }

    pub fn download_host(self) -> &'static str {
        self.download_origin().trim_start_matches("https://")
    }

    pub fn upload_host(self) -> &'static str {
        self.upload_origin().trim_start_matches("https://")
    }

    /// Planned decimal MB for this route, including the regional upload limit.
    pub fn payload(self, size_mb: u32) -> Result<(u32, u32), Error> {
        let (down, up) = crate::payload(size_mb)?;
        match self {
            Self::Cloudflare => Ok((down, up)),
            _ => Ok((down, up.min(15))),
        }
    }
}

impl FromStr for Route {
    type Err = String;

    fn from_str(id: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|route| route.id() == id)
            .ok_or_else(|| "Choose cloudflare, hil, ash, nbg1, hel1, sin or fsn1".into())
    }
}
