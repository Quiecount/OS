Name:           osmedic-agent
Version:        0.1.0
Release:        2%{?dist}
Summary:        OSMedic collector for openEuler virtual machines
License:        LicenseRef-OSMedic
Source0:        %{name}-%{version}.tar.gz
Requires:       python3 >= 3.9, coreutils, systemd
ExclusiveArch:  x86_64

# Prebuilt on the target openEuler release. Preserve BTF in the eBPF object files.
%global debug_package %{nil}
%global __os_install_post %{nil}

%description
Collect OSMedic probe measurements on an openEuler guest and send them to an
OSMedic dashboard when a capture is requested.

%prep
%setup -q

%install
agent=%{buildroot}%{_libexecdir}/osmedic-agent
install -d "$agent"/{build,dashboard,report}
install -m 0755 build/{syscall_hotspot,cpu_hog,io_latency,mem_pressure,lock_contention,net_latency} "$agent/build/"
install -m 0644 build/{io_latency,mem_pressure,lock_contention,net_latency}.bpf.o "$agent/build/"
install -m 0644 dashboard/*.py "$agent/dashboard/"
install -d "$agent/dashboard/static"
install -m 0644 dashboard/static/* "$agent/dashboard/static/"
install -m 0644 report/*.py "$agent/report/"
install -D -m 0755 dashboard/packaging/osmedic-agent %{buildroot}%{_bindir}/osmedic-agent
install -D -m 0644 dashboard/packaging/osmedic-agent.service %{buildroot}%{_unitdir}/osmedic-agent.service
install -d -m 0700 %{buildroot}%{_sysconfdir}/osmedic-agent

%post
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload || :
fi

%preun
if [ "$1" -eq 0 ] && [ -d /run/systemd/system ]; then
    systemctl disable --now osmedic-agent.service || :
fi

%postun
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload || :
fi

%files
%{_bindir}/osmedic-agent
%{_libexecdir}/osmedic-agent
%{_unitdir}/osmedic-agent.service
%dir %attr(0700,root,root) %{_sysconfdir}/osmedic-agent
