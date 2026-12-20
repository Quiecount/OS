Name: osmedic-unified
Version: 1.0.5
Release: 1
Summary: OSMedic dashboard and guest viewer
License: LicenseRef-OSMedic
Source0: runtime.tar.gz
Requires: python3 >= 3.11, coreutils, openssl, util-linux, systemd, libbpf
ExclusiveArch: x86_64
%global debug_package %{nil}
%global __os_install_post %{nil}

%description
On-demand host and collector bundle for openEuler 24.03.

%install
dest=%{buildroot}%{_libexecdir}/osmedic-unified
mkdir -p "$dest"
tar xzf %{SOURCE0} -C "$dest"
ln -s /var/lib/osmedic-unified/output "$dest/output"

%files
%{_libexecdir}/osmedic-unified
