/*
 * acprobe: the r1.9a diagnostic probe (US-22.P9, packet 155 rev 1.9a; Reviewer findings 3, 4 and 8 of
 * reviewer-diag-159d1-stduser.md). It measures; it fixes nothing and ships nowhere.
 *
 *   acprobe launch <bin folder> <git copy folder>   (host side, not elevated or elevated, never in an AppContainer)
 *   acprobe probe                                   (inside the AppContainer; started by launch)
 *
 * launch makes its own run folder <the user's LocalAppData>\Temp\acprobe-<pid> (with ws\ in it; the folder os.tmpdir() gives
 * the harness tests, read from the user's profile, not from an inherited TEMP) and its own AppContainer profile, gives the
 * profile's SID access to exactly three folders (the run folder: full; the bin and git copy folders: read and execute),
 * runs three children in the AppContainer with cwd ws\ (this program's probe mode, git --version and git rev-parse
 * --show-toplevel), prints what they wrote, then takes every grant back, deletes the run folder and the profile.
 * No other file, folder, device or setting is changed. Every line it prints starts with "ACPROBE ".
 */
#define WIN32_LEAN_AND_MEAN
#define _CRT_SECURE_NO_WARNINGS
#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif
#include <windows.h>
#include <userenv.h>
#include <sddl.h>
#include <aclapi.h>
#include <shlobj.h>
#include <stdarg.h>
#include <stdio.h>
#include <wchar.h>

#define BUF 1024

static void say(const wchar_t *fmt, ...)
{
	wchar_t w[4 * BUF];
	char u[16 * BUF];
	va_list ap;
	int n;

	va_start(ap, fmt);
	_vsnwprintf(w, 4 * BUF - 1, fmt, ap);
	va_end(ap);
	w[4 * BUF - 1] = 0;
	n = WideCharToMultiByte(CP_UTF8, 0, w, -1, u, (int)sizeof(u), NULL, NULL);
	if (n <= 0)
		strcpy(u, "(unprintable)");
	printf("ACPROBE %s\n", u);
	fflush(stdout);
}

/* ---- probe mode (inside the AppContainer) ---- */

static const struct { DWORD flag; const wchar_t *name; } VOLS[] = {
	{ VOLUME_NAME_DOS, L"DOS" }, { VOLUME_NAME_GUID, L"GUID" }, { VOLUME_NAME_NT, L"NT" }, { VOLUME_NAME_NONE, L"NONE" },
};
static const struct { DWORD flag; const wchar_t *name; } NAMES[] = {
	{ FILE_NAME_NORMALIZED, L"NORMALIZED" }, { FILE_NAME_OPENED, L"OPENED" },
};

static void final_paths(const wchar_t *target, const wchar_t *path)
{
	HANDLE h = CreateFileW(path, 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING,
			       FILE_FLAG_BACKUP_SEMANTICS, NULL);
	size_t v, n;

	if (h == INVALID_HANDLE_VALUE) {
		say(L"open target=%ls ok=0 err=%lu path=%ls", target, GetLastError(), path);
		return;
	}
	say(L"open target=%ls ok=1 err=0 path=%ls", target, path);
	for (v = 0; v < ARRAYSIZE(VOLS); v++)
		for (n = 0; n < ARRAYSIZE(NAMES); n++) {
			wchar_t out[BUF];
			DWORD ret, err;

			out[0] = 0;
			SetLastError(0);
			ret = GetFinalPathNameByHandleW(h, out, BUF, VOLS[v].flag | NAMES[n].flag);
			err = GetLastError();
			if (!ret || ret >= BUF)
				out[0] = 0;
			say(L"gfp target=%ls vol=%ls name=%ls ret=%lu err=%lu path=%ls", target, VOLS[v].name, NAMES[n].name,
			    ret, ret && ret < BUF ? 0UL : err, out);
		}
	CloseHandle(h);
}

static void open_line(const wchar_t *what, const wchar_t *path, DWORD access, DWORD flags)
{
	HANDLE h = CreateFileW(path, access, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING,
			       flags, NULL);
	DWORD err = GetLastError();

	say(L"%ls ok=%d err=%lu path=%ls", what, h != INVALID_HANDLE_VALUE, h != INVALID_HANDLE_VALUE ? 0UL : err, path);
	if (h != INVALID_HANDLE_VALUE)
		CloseHandle(h);
}

static int probe(void)
{
	wchar_t cwd[BUF], sys[BUF], out[BUF], drive[3], root[4];
	HANDLE tok;
	DWORD ac = 0, len = 0, ret, err;
	size_t i;

	if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) {
		if (!GetTokenInformation(tok, TokenIsAppContainer, &ac, sizeof(ac), &len))
			ac = 0;
		CloseHandle(tok);
	}
	say(L"child-token appcontainer=%lu", ac);
	ret = GetCurrentDirectoryW(BUF, cwd);
	if (!ret || ret >= BUF) {
		say(L"cwd ok=0 err=%lu", GetLastError());
		return 2;
	}
	/* GetCurrentDirectoryW keeps a trailing backslash only at a drive root; CreateFileW wants none elsewhere. */
	say(L"cwd ok=1 path=%ls", cwd);
	ret = GetSystemDirectoryW(sys, BUF);
	if (!ret || ret >= BUF) {
		say(L"sysdir ok=0 err=%lu", GetLastError());
		return 2;
	}
	say(L"sysdir ok=1 path=%ls", sys);
	final_paths(L"cwd", cwd);
	final_paths(L"sysdir", sys);

	SetLastError(0);
	ret = GetLongPathNameW(cwd, out, BUF);
	err = GetLastError();
	say(L"longpath ret=%lu err=%lu path=%ls", ret, ret && ret < BUF ? 0UL : err, ret && ret < BUF ? out : L"");

	drive[0] = sys[0]; drive[1] = L':'; drive[2] = 0;
	SetLastError(0);
	ret = QueryDosDeviceW(drive, out, BUF);
	err = GetLastError();
	say(L"querydosdevice drive=%ls ret=%lu err=%lu target=%ls", drive, ret, ret ? 0UL : err, ret ? out : L"");

	root[0] = sys[0]; root[1] = L':'; root[2] = L'\\'; root[3] = 0;
	SetLastError(0);
	ret = GetVolumeNameForVolumeMountPointW(root, out, BUF);
	err = GetLastError();
	say(L"volumename root=%ls ok=%lu err=%lu name=%ls", root, ret, ret ? 0UL : err, ret ? out : L"");

	open_line(L"mountmgr", L"\\\\.\\MountPointManager", 0, 0);

	/* Every ancestor of the cwd: attributes and a list-directory open (the reads GetLongPathNameW needs). */
	for (i = 0; cwd[i]; i++) {
		wchar_t anc[BUF];
		DWORD a;

		if (cwd[i] != L'\\' || i < 2)
			continue;
		wcsncpy(anc, cwd, i + 1);
		anc[i + 1] = 0;
		if (i > 2)
			anc[i] = 0; /* C:\Users, not C:\Users\ ; the root keeps its backslash */
		SetLastError(0);
		a = GetFileAttributesW(anc);
		err = GetLastError();
		say(L"ancestor attrs ok=%d err=%lu path=%ls", a != INVALID_FILE_ATTRIBUTES,
		    a != INVALID_FILE_ATTRIBUTES ? 0UL : err, anc);
		open_line(L"ancestor list", anc, FILE_LIST_DIRECTORY, FILE_FLAG_BACKUP_SEMANTICS);
	}

	/* Finding 8: the device and the bare name, read only and read-write. */
	open_line(L"nul device r", L"\\\\.\\NUL", GENERIC_READ, 0);
	open_line(L"nul device rw", L"\\\\.\\NUL", GENERIC_READ | GENERIC_WRITE, 0);
	open_line(L"nul bare r", L"NUL", GENERIC_READ, 0);
	open_line(L"nul bare rw", L"NUL", GENERIC_READ | GENERIC_WRITE, 0);
	say(L"probe-end");
	return 0;
}

/* ---- launch mode (host side) ---- */

static PSID ac_sid;
static wchar_t ac_name[64];

/* Grants (or takes back) mask for the AppContainer SID on one of this run's own folders, inherited by what is inside. */
static int set_access(const wchar_t *path, DWORD mask, ACCESS_MODE mode)
{
	PACL old = NULL, acl = NULL;
	PSECURITY_DESCRIPTOR sd = NULL;
	EXPLICIT_ACCESSW ea;
	DWORD e;

	ZeroMemory(&ea, sizeof(ea));
	ea.grfAccessPermissions = mask;
	ea.grfAccessMode = mode;
	ea.grfInheritance = SUB_CONTAINERS_AND_OBJECTS_INHERIT;
	ea.Trustee.TrusteeForm = TRUSTEE_IS_SID;
	ea.Trustee.TrusteeType = TRUSTEE_IS_WELL_KNOWN_GROUP;
	ea.Trustee.ptstrName = (LPWSTR)ac_sid;
	e = GetNamedSecurityInfoW(path, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, &old, NULL, &sd);
	if (e == ERROR_SUCCESS)
		e = SetEntriesInAclW(1, &ea, old, &acl);
	if (e == ERROR_SUCCESS)
		e = SetNamedSecurityInfoW((LPWSTR)path, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, acl, NULL);
	say(L"%ls err=%lu path=%ls", mode == GRANT_ACCESS ? L"grant" : L"revoke", e, path);
	if (acl)
		LocalFree(acl);
	if (sd)
		LocalFree(sd);
	return e == ERROR_SUCCESS;
}

static void print_dacl(const wchar_t *path)
{
	PSECURITY_DESCRIPTOR sd = NULL;
	LPWSTR s = NULL;
	DWORD e = GetNamedSecurityInfoW(path, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, NULL, NULL, &sd);

	if (e == ERROR_SUCCESS &&
	    ConvertSecurityDescriptorToStringSecurityDescriptorW(sd, SDDL_REVISION_1, DACL_SECURITY_INFORMATION, &s, NULL))
		say(L"host-dacl path=%ls sddl=%ls", path, s);
	else
		say(L"host-dacl path=%ls err=%lu", path, e ? e : GetLastError());
	if (s)
		LocalFree(s);
	if (sd)
		LocalFree(sd);
}

static void host_facts(void)
{
	typedef LONG(WINAPI * RtlGetVersionFn)(OSVERSIONINFOEXW *);
	RtlGetVersionFn get = (RtlGetVersionFn)(void *)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "RtlGetVersion");
	OSVERSIONINFOEXW v;
	DWORD ubr = 0, size = sizeof(ubr), elev = 0, len = 0, n = BUF;
	wchar_t edition[128], type[128], user[BUF];
	DWORD esize = sizeof(edition), tsize = sizeof(type);
	HANDLE tok;

	ZeroMemory(&v, sizeof(v));
	v.dwOSVersionInfoSize = sizeof(v);
	if (get)
		get(&v);
	if (RegGetValueW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", L"UBR", RRF_RT_REG_DWORD,
			 NULL, &ubr, &size) != ERROR_SUCCESS)
		ubr = 0;
	if (RegGetValueW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", L"EditionID", RRF_RT_REG_SZ,
			 NULL, edition, &esize) != ERROR_SUCCESS)
		wcscpy(edition, L"?");
	if (RegGetValueW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", L"InstallationType",
			 RRF_RT_REG_SZ, NULL, type, &tsize) != ERROR_SUCCESS)
		wcscpy(type, L"?");
	if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) {
		if (!GetTokenInformation(tok, TokenElevation, &elev, sizeof(elev), &len))
			elev = 0;
		CloseHandle(tok);
	}
	if (!GetUserNameW(user, &n))
		wcscpy(user, L"?");
	say(L"host build=%lu.%lu.%lu.%lu edition=%ls type=%ls elevated=%lu user=%ls", v.dwMajorVersion, v.dwMinorVersion,
	    v.dwBuildNumber, ubr, edition, type, elev, user);
}

/* Runs cmdline in the AppContainer with cwd ws; its stdout and stderr go to outfile; prints them, then the exit code. */
static DWORD proof_last_exit = 0xffffffff;

static int run_in_container(const wchar_t *label, const wchar_t *app, const wchar_t *args, const wchar_t *ws,
			    const wchar_t *outfile)
{
	SECURITY_ATTRIBUTES sa = { sizeof(sa), NULL, TRUE };
	SECURITY_CAPABILITIES caps;
	STARTUPINFOEXW si;
	PROCESS_INFORMATION pi;
	SIZE_T size = 0;
	HANDLE out, in, job, handles[2];
	JOBOBJECT_EXTENDED_LIMIT_INFORMATION lim;
	wchar_t cmd[2 * BUF];
	DWORD code = 0, w;
	char line[4096];
	FILE *f;
	int ok = 0;

	out = CreateFileW(outfile, GENERIC_WRITE, FILE_SHARE_READ, &sa, CREATE_ALWAYS, 0, NULL);
	in = CreateFileW(L"NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa, OPEN_EXISTING, 0, NULL);
	if (out == INVALID_HANDLE_VALUE || in == INVALID_HANDLE_VALUE) {
		say(L"run label=%ls started=0 err=%lu", label, GetLastError());
		return 0;
	}
	_snwprintf(cmd, 2 * BUF - 1, L"\"%ls\" %ls", app, args);
	cmd[2 * BUF - 1] = 0;
	ZeroMemory(&caps, sizeof(caps));
	caps.AppContainerSid = ac_sid; /* no capabilities */
	ZeroMemory(&si, sizeof(si));
	si.StartupInfo.cb = sizeof(si);
	si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
	si.StartupInfo.hStdInput = in;
	si.StartupInfo.hStdOutput = out;
	si.StartupInfo.hStdError = out;
	handles[0] = in;
	handles[1] = out;
	InitializeProcThreadAttributeList(NULL, 2, 0, &size);
	si.lpAttributeList = (LPPROC_THREAD_ATTRIBUTE_LIST)HeapAlloc(GetProcessHeap(), 0, size);
	job = CreateJobObjectW(NULL, NULL);
	ZeroMemory(&lim, sizeof(lim));
	lim.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
	if (si.lpAttributeList && job && InitializeProcThreadAttributeList(si.lpAttributeList, 2, 0, &size) &&
	    UpdateProcThreadAttribute(si.lpAttributeList, 0, PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, &caps,
				      sizeof(caps), NULL, NULL) &&
	    UpdateProcThreadAttribute(si.lpAttributeList, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, handles, sizeof(handles),
				      NULL, NULL) &&
	    SetInformationJobObject(job, JobObjectExtendedLimitInformation, &lim, sizeof(lim)) &&
	    CreateProcessW(app, cmd, NULL, NULL, TRUE, EXTENDED_STARTUPINFO_PRESENT | CREATE_SUSPENDED | CREATE_NO_WINDOW,
			   NULL, ws, &si.StartupInfo, &pi)) {
		if (!AssignProcessToJobObject(job, pi.hProcess)) {
			say(L"run label=%ls job err=%lu", label, GetLastError());
			TerminateProcess(pi.hProcess, 1);
		} else {
			ResumeThread(pi.hThread);
			w = WaitForSingleObject(pi.hProcess, 60000);
			if (w != WAIT_OBJECT_0) {
				TerminateJobObject(job, 1);
				WaitForSingleObject(pi.hProcess, 5000);
				say(L"run label=%ls timeout=1", label);
			} else {
				ok = 1;
			}
		}
		GetExitCodeProcess(pi.hProcess, &code);
		proof_last_exit = code;
		CloseHandle(pi.hThread);
		CloseHandle(pi.hProcess);
		say(L"run label=%ls started=1 exit=%lu", label, code);
	} else {
		say(L"run label=%ls started=0 err=%lu", label, GetLastError());
	}
	if (si.lpAttributeList) {
		DeleteProcThreadAttributeList(si.lpAttributeList);
		HeapFree(GetProcessHeap(), 0, si.lpAttributeList);
	}
	if (job)
		CloseHandle(job);
	CloseHandle(out);
	CloseHandle(in);
	f = _wfopen(outfile, L"rb");
	if (f) {
		while (fgets(line, sizeof(line), f)) {
			size_t n = strlen(line);
			while (n && (line[n - 1] == '\n' || line[n - 1] == '\r'))
				line[--n] = 0;
			printf("ACPROBE [%ls] %s\n", label, line);
		}
		fclose(f);
		fflush(stdout);
	}
	return ok;
}

static int host_git(const wchar_t *git, const wchar_t *args, const wchar_t *cwd)
{
	STARTUPINFOW si;
	PROCESS_INFORMATION pi;
	wchar_t cmd[2 * BUF];
	DWORD code = 1;

	_snwprintf(cmd, 2 * BUF - 1, L"\"%ls\" %ls", git, args);
	cmd[2 * BUF - 1] = 0;
	ZeroMemory(&si, sizeof(si));
	si.cb = sizeof(si);
	if (!CreateProcessW(git, cmd, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, cwd, &si, &pi))
		return 0;
	WaitForSingleObject(pi.hProcess, 60000);
	GetExitCodeProcess(pi.hProcess, &code);
	CloseHandle(pi.hThread);
	CloseHandle(pi.hProcess);
	return code == 0;
}

static void remove_tree(const wchar_t *dir)
{
	wchar_t pat[BUF], sub[BUF];
	WIN32_FIND_DATAW fd;
	HANDLE h;

	_snwprintf(pat, BUF - 1, L"%ls\\*", dir);
	pat[BUF - 1] = 0;
	h = FindFirstFileW(pat, &fd);
	if (h != INVALID_HANDLE_VALUE) {
		do {
			if (!wcscmp(fd.cFileName, L".") || !wcscmp(fd.cFileName, L".."))
				continue;
			_snwprintf(sub, BUF - 1, L"%ls\\%ls", dir, fd.cFileName);
			sub[BUF - 1] = 0;
			if (fd.dwFileAttributes & FILE_ATTRIBUTE_READONLY)
				SetFileAttributesW(sub, fd.dwFileAttributes & ~FILE_ATTRIBUTE_READONLY);
			if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) && !(fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT))
				remove_tree(sub);
			else if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
				RemoveDirectoryW(sub);
			else
				DeleteFileW(sub);
		} while (FindNextFileW(h, &fd));
		FindClose(h);
	}
	RemoveDirectoryW(dir);
}

static int launch(const wchar_t *bin, const wchar_t *gitdir)
{
	wchar_t tmp[BUF], run[BUF], ws[BUF], exe[BUF], git[BUF], outf[BUF], fin[BUF];
	LPWSTR sidstr = NULL;
	PWSTR lad = NULL;
	HRESULT hr;
	HANDLE h;
	DWORD ret;
	size_t i;
	int ok = 1, granted_run = 0, granted_bin = 0, granted_git = 0;

	host_facts();
	ret = GetTempPathW(BUF, tmp);
	say(L"setup env-temp=%ls", ret && ret < BUF ? tmp : L"");
	if (FAILED(SHGetKnownFolderPath(&FOLDERID_LocalAppData, 0, NULL, &lad))) {
		say(L"setup localappdata err=1");
		return 3;
	}
	_snwprintf(run, BUF - 1, L"%ls\\Temp\\acprobe-%lu", lad, GetCurrentProcessId());
	CoTaskMemFree(lad);
	run[BUF - 1] = 0;
	_snwprintf(ws, BUF - 1, L"%ls\\ws", run);
	ws[BUF - 1] = 0;
	_snwprintf(exe, BUF - 1, L"%ls\\acprobe.exe", bin);
	exe[BUF - 1] = 0;
	_snwprintf(git, BUF - 1, L"%ls\\cmd\\git.exe", gitdir);
	git[BUF - 1] = 0;
	if (!CreateDirectoryW(run, NULL) || !CreateDirectoryW(ws, NULL)) {
		say(L"setup run-folder err=%lu path=%ls", GetLastError(), run);
		return 3;
	}
	say(L"setup run-folder ok=1 path=%ls", run);
	/* The repository for the git control, made outside the sandbox with the same git copy. */
	say(L"setup host-git-init ok=%d", host_git(git, L"init -q", ws));
	h = CreateFileW(ws, 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING,
			FILE_FLAG_BACKUP_SEMANTICS, NULL);
	fin[0] = 0;
	if (h != INVALID_HANDLE_VALUE) {
		ret = GetFinalPathNameByHandleW(h, fin, BUF, VOLUME_NAME_DOS);
		if (!ret || ret >= BUF)
			fin[0] = 0;
		CloseHandle(h);
	}
	say(L"host-final ws=%ls", fin);
	/* The DACL of the workspace and of every ancestor, read on the host. */
	for (i = 0; ws[i]; i++) {
		wchar_t anc[BUF];

		if (ws[i] != L'\\' || i < 2)
			continue;
		wcsncpy(anc, ws, i + 1);
		anc[i + 1] = 0;
		if (i > 2)
			anc[i] = 0;
		print_dacl(anc);
	}
	print_dacl(ws);

	_snwprintf(ac_name, 63, L"Athena.AcProbe.%lu", GetCurrentProcessId());
	ac_name[63] = 0;
	hr = CreateAppContainerProfile(ac_name, ac_name, L"Athena acprobe (r1.9a diagnostic)", NULL, 0, &ac_sid);
	if (hr == HRESULT_FROM_WIN32(ERROR_ALREADY_EXISTS))
		hr = DeriveAppContainerSidFromAppContainerName(ac_name, &ac_sid);
	if (FAILED(hr)) {
		say(L"setup profile hr=0x%08lx", (unsigned long)hr);
		remove_tree(run);
		return 3;
	}
	if (ConvertSidToStringSidW(ac_sid, &sidstr)) {
		say(L"setup profile ok=1 name=%ls sid=%ls", ac_name, sidstr);
		LocalFree(sidstr);
	}
	granted_run = set_access(run, FILE_ALL_ACCESS, GRANT_ACCESS);
	granted_bin = set_access(bin, FILE_GENERIC_READ | FILE_GENERIC_EXECUTE, GRANT_ACCESS);
	granted_git = set_access(gitdir, FILE_GENERIC_READ | FILE_GENERIC_EXECUTE, GRANT_ACCESS);
	if (granted_run && granted_bin && granted_git) {
		_snwprintf(outf, BUF - 1, L"%ls\\out-probe.txt", run);
		outf[BUF - 1] = 0;
		ok &= run_in_container(L"probe", exe, L"probe", ws, outf);
		_snwprintf(outf, BUF - 1, L"%ls\\out-git-version.txt", run);
		outf[BUF - 1] = 0;
		ok &= run_in_container(L"git-version", git, L"--version", ws, outf);
		_snwprintf(outf, BUF - 1, L"%ls\\out-git-toplevel.txt", run);
		outf[BUF - 1] = 0;
		ok &= run_in_container(L"git-toplevel", git, L"rev-parse --show-toplevel", ws, outf);
	} else {
		ok = 0;
	}
	if (granted_git)
		ok &= set_access(gitdir, FILE_GENERIC_READ | FILE_GENERIC_EXECUTE, REVOKE_ACCESS);
	if (granted_bin)
		ok &= set_access(bin, FILE_GENERIC_READ | FILE_GENERIC_EXECUTE, REVOKE_ACCESS);
	if (granted_run)
		ok &= set_access(run, FILE_ALL_ACCESS, REVOKE_ACCESS);
	remove_tree(run);
	ok &= GetFileAttributesW(run) == INVALID_FILE_ATTRIBUTES;
	hr = DeleteAppContainerProfile(ac_name);
	ok &= SUCCEEDED(hr);
	FreeSid(ac_sid);
	say(L"cleanup ok=%d profile-hr=0x%08lx", ok, (unsigned long)hr);
	say(L"launch-end ok=%d", ok);
	return ok ? 0 : 4;
}

/* ---- r1.9b proof mode (host side, standard user) ----------------------------------------------------------
 * acprobe proof <patched folder> <athena.1 folder> <patched git.exe relative path> <athena.1 git.exe relative path>
 * A18 assertions 1-9 and 10a. One AppContainer profile for the whole proof; grants only on this run's own folders
 * (the run folder full, the two git copies read and execute), taken back afterwards. Fixtures (repositories,
 * junctions, the ceiling's parent .git) are made inside the run folder. The test-only subst drive and the D: check
 * touch nothing outside the run folder except the drive mapping, which is removed. Each assertion prints
 * "PROOF <id> PASS|FAIL <detail>"; any FAIL makes the exit code 1.
 */
static int proof_fail;
static int proof_seq;
static wchar_t proof_run_dir[BUF];

static void proof_result(const wchar_t *id, int pass, const wchar_t *fmt, ...)
{
	wchar_t w[4 * BUF];
	va_list ap;

	va_start(ap, fmt);
	_vsnwprintf(w, 4 * BUF - 1, fmt, ap);
	va_end(ap);
	w[4 * BUF - 1] = 0;
	say(L"PROOF %ls %ls %ls", id, pass ? L"PASS" : L"FAIL", w);
	if (!pass)
		proof_fail = 1;
}

static void host_final(const wchar_t *path, wchar_t *out, DWORD cap)
{
	HANDLE h = CreateFileW(path, 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING,
			       FILE_FLAG_BACKUP_SEMANTICS, NULL);
	DWORD n;

	out[0] = 0;
	if (h == INVALID_HANDLE_VALUE)
		return;
	n = GetFinalPathNameByHandleW(h, out, cap, VOLUME_NAME_DOS);
	CloseHandle(h);
	if (!n || n >= cap) {
		out[0] = 0;
		return;
	}
	if (!wcsncmp(out, L"\\\\?\\", 4))
		memmove(out, out + 4, (wcslen(out + 4) + 1) * sizeof(wchar_t));
	for (n = 0; out[n]; n++)
		if (out[n] == L'\\')
			out[n] = L'/';
}

static int has_bad_path(const wchar_t *t)
{
	const wchar_t *p;

	if (wcsstr(t, L"GLOBALROOT") || wcsstr(t, L"Volume{"))
		return 1;
	for (p = t; (p = wcsstr(p, L"/Device/")) != NULL; p++)
		if (p == t || p[-1] == L'\n' || p[-1] == L' ')
			return 1;
	return 0;
}

/* inside=1: in the AppContainer; inside=0: on the host. Returns the exit code (0xffffffff if not started). */
static DWORD proof_exec(int inside, const wchar_t *label, const wchar_t *exe, const wchar_t *args, const wchar_t *cwd,
			wchar_t *text, DWORD cap)
{
	wchar_t cmd[4 * BUF], outfile[BUF];
	DWORD code = 0xffffffff;
	FILE *f;
	char buf[4096], all[65536];
	size_t used = 0;

	_snwprintf(outfile, BUF - 1, L"%ls\\proof-%d.txt", proof_run_dir, ++proof_seq);
	outfile[BUF - 1] = 0;
	proof_last_exit = 0xffffffff;
	if (inside) {
		run_in_container(label, exe, args, cwd, outfile);
		code = proof_last_exit;
	} else {
		STARTUPINFOW si;
		PROCESS_INFORMATION pi;
		SECURITY_ATTRIBUTES sa = { sizeof(sa), NULL, TRUE };
		HANDLE out = CreateFileW(outfile, GENERIC_WRITE, FILE_SHARE_READ, &sa, CREATE_ALWAYS, 0, NULL);

		_snwprintf(cmd, 4 * BUF - 1, L"\"%ls\" %ls", exe, args);
		cmd[4 * BUF - 1] = 0;
		ZeroMemory(&si, sizeof(si));
		si.cb = sizeof(si);
		si.dwFlags = STARTF_USESTDHANDLES;
		si.hStdOutput = out;
		si.hStdError = out;
		if (CreateProcessW(exe, cmd, NULL, NULL, TRUE, CREATE_NO_WINDOW, NULL, cwd, &si, &pi)) {
			WaitForSingleObject(pi.hProcess, 120000);
			GetExitCodeProcess(pi.hProcess, &code);
			CloseHandle(pi.hThread);
			CloseHandle(pi.hProcess);
		}
		CloseHandle(out);
		say(L"host-run label=%ls exit=%lu", label, code);
	}
	all[0] = 0;
	f = _wfopen(outfile, L"rb");
	if (f) {
		while (fgets(buf, sizeof(buf), f))
			if (used + strlen(buf) < sizeof(all) - 1) {
				strcpy(all + used, buf);
				used += strlen(buf);
			}
		fclose(f);
	}
	if (!inside) {
		size_t i;
		for (i = 0; all[i]; i++)
			;
	}
	MultiByteToWideChar(CP_UTF8, 0, all, -1, text, cap);
	text[cap - 1] = 0;
	while (*text && (text[wcslen(text) - 1] == L'\n' || text[wcslen(text) - 1] == L'\r'))
		text[wcslen(text) - 1] = 0;
	if (!inside) {
		wchar_t *q;
		for (q = text; *q; q++)
			if (*q == L'\n')
				say(L"[host %ls] %.*ls", label, (int)(wcschr(q, L'\n') - q), q), q = wcschr(q, L'\n');
	}
	return code;
}

static int make_junction(const wchar_t *link, const wchar_t *target)
{
	wchar_t cmd[4 * BUF], sys[BUF], comspec[BUF];
	STARTUPINFOW si;
	PROCESS_INFORMATION pi;
	DWORD code = 1, attrs;

	GetSystemDirectoryW(sys, BUF);
	_snwprintf(comspec, BUF - 1, L"%ls\\cmd.exe", sys);
	comspec[BUF - 1] = 0;
	_snwprintf(cmd, 4 * BUF - 1, L"\"%ls\" /d /c \"mklink /J \"%ls\" \"%ls\"\"", comspec, link, target);
	cmd[4 * BUF - 1] = 0;
	ZeroMemory(&si, sizeof(si));
	si.cb = sizeof(si);
	if (!CreateProcessW(comspec, cmd, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) {
		say(L"make_junction CreateProcessW err=%lu link=%ls target=%ls", GetLastError(), link, target);
		return 0;
	}
	WaitForSingleObject(pi.hProcess, 30000);
	GetExitCodeProcess(pi.hProcess, &code);
	CloseHandle(pi.hThread);
	CloseHandle(pi.hProcess);
	attrs = GetFileAttributesW(link);
	if (code != 0 || attrs == INVALID_FILE_ATTRIBUTES || !(attrs & FILE_ATTRIBUTE_REPARSE_POINT)) {
		say(L"make_junction failed exit=%lu attrs=0x%08lx link=%ls target=%ls", code, (unsigned long)attrs, link, target);
		return 0;
	}
	return 1;
}

/* A ceiling spelling with forward slashes (git's ceiling list is separated by ';'). */
static void fwd(wchar_t *s)
{
	for (; *s; s++)
		if (*s == L'\\')
			*s = L'/';
}

/*
 * One GIT_CEILING_DIRECTORIES case, run in the non-repo directory sub under the parent repo.
 * mode 0: git must find the parent (exit 0, output == the parent's final path).
 * mode 1: the ceiling must hold (exit 128, "not a git repository").
 */
static int ceiling_case(const wchar_t *exe, const wchar_t *sub, const wchar_t *finparent, const wchar_t *label,
			const wchar_t *value, int mode, wchar_t *t)
{
	DWORD code;
	int ok;

	SetEnvironmentVariableW(L"GIT_CEILING_DIRECTORIES", value);
	code = proof_exec(1, label, exe, L"rev-parse --show-toplevel", sub, t, 8 * BUF);
	SetEnvironmentVariableW(L"GIT_CEILING_DIRECTORIES", NULL);
	if (mode == 0)
		ok = code == 0 && !wcscmp(t, finparent);
	else
		ok = code == 128 && wcsstr(t, L"not a git repository") != NULL;
	say(L"ceiling case=%ls value=%ls exit=%lu out=%ls expect=%ls ok=%d", label, value ? value : L"(unset)", code, t,
	    mode == 0 ? L"exit 0 + parent final path" : L"exit 128 + not a git repository", ok);
	return ok;
}

static int resolve_local_appdata(wchar_t *prof, DWORD pcap, wchar_t *lad, DWORD lcap)
{
	HANDLE tok = NULL;
	DWORD plen = pcap, gerr = 0;
	PWSTR kf = NULL;
	HRESULT hr = E_FAIL;

	prof[0] = 0;
	lad[0] = 0;
	if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) {
		if (!GetUserProfileDirectoryW(tok, prof, &plen)) {
			gerr = GetLastError();
			prof[0] = 0;
		}
		CloseHandle(tok);
	} else {
		gerr = GetLastError();
	}
	if (prof[0]) {
		wchar_t appdata[BUF];

		_snwprintf(appdata, BUF - 1, L"%ls\\AppData", prof);
		appdata[BUF - 1] = 0;
		CreateDirectoryW(appdata, NULL);
		_snwprintf(lad, lcap - 1, L"%ls\\AppData\\Local", prof);
		lad[lcap - 1] = 0;
		CreateDirectoryW(lad, NULL);
		say(L"setup profile-dir=%ls localappdata=%ls source=GetUserProfileDirectoryW", prof, lad);
		return 1;
	}
	hr = SHGetKnownFolderPath(&FOLDERID_LocalAppData, KF_FLAG_CREATE, NULL, &kf);
	if (SUCCEEDED(hr) && kf && kf[0]) {
		wcsncpy(lad, kf, lcap - 1);
		lad[lcap - 1] = 0;
		CoTaskMemFree(kf);
		say(L"setup localappdata=%ls source=SHGetKnownFolderPath", lad);
		return 1;
	}
	if (kf)
		CoTaskMemFree(kf);
	say(L"setup localappdata err=1 profile-err=%lu kf-hr=0x%08lx", gerr, (unsigned long)hr);
	return 0;
}

static int proof(const wchar_t *pdir, const wchar_t *cdir, const wchar_t *prel, const wchar_t *crel, const wchar_t *dws)
{
	wchar_t ceilp[BUF], ceils[BUF];
	wchar_t ws[BUF], exe[BUF], probeexe[BUF], parent[BUF], sub[BUF], j[BUF], outside[BUF], janc[BUF], jws[BUF];
	wchar_t fin[BUF], finparent[BUF], t[8 * BUF], self[BUF], dpath[BUF];
	wchar_t prof[BUF], lad[BUF], tmpdir[BUF], roaming[BUF];
	LPWSTR sidstr = NULL;
	HRESULT hr;
	DWORD code;
	int ok = 1, g_run = 0, g_p = 0, g_c = 0, g_self = 0, subst_done = 0;
	wchar_t selfdir[BUF];
	wchar_t drive = 0;

	host_facts();
	if (!resolve_local_appdata(prof, BUF, lad, BUF))
		return 3;
	_snwprintf(tmpdir, BUF - 1, L"%ls\\Temp", lad);
	tmpdir[BUF - 1] = 0;
	CreateDirectoryW(tmpdir, NULL);
	if (prof[0]) {
		_snwprintf(roaming, BUF - 1, L"%ls\\AppData\\Roaming", prof);
		roaming[BUF - 1] = 0;
		CreateDirectoryW(roaming, NULL);
		SetEnvironmentVariableW(L"USERPROFILE", prof);
		SetEnvironmentVariableW(L"HOME", prof);
		SetEnvironmentVariableW(L"APPDATA", roaming);
	}
	SetEnvironmentVariableW(L"LOCALAPPDATA", lad);
	SetEnvironmentVariableW(L"TEMP", tmpdir);
	SetEnvironmentVariableW(L"TMP", tmpdir);
	_snwprintf(proof_run_dir, BUF - 1, L"%ls\\acproof-%lu", tmpdir, GetCurrentProcessId());
	proof_run_dir[BUF - 1] = 0;
	if (!CreateDirectoryW(proof_run_dir, NULL)) {
		say(L"setup run folder err=%lu path=%ls", GetLastError(), proof_run_dir);
		return 3;
	}
	_snwprintf(parent, BUF - 1, L"%ls\\p", proof_run_dir);
	_snwprintf(ws, BUF - 1, L"%ls\\p\\ws", proof_run_dir);
	CreateDirectoryW(parent, NULL);
	CreateDirectoryW(ws, NULL);
	_snwprintf(sub, BUF - 1, L"%ls\\sub", ws);
	CreateDirectoryW(sub, NULL);
	/* assertion 5 fixture: its own parent repo, with a child directory that is not a repo */
	_snwprintf(ceilp, BUF - 1, L"%ls\\ceil", proof_run_dir);
	ceilp[BUF - 1] = 0;
	CreateDirectoryW(ceilp, NULL);
	_snwprintf(ceils, BUF - 1, L"%ls\\sub", ceilp);
	ceils[BUF - 1] = 0;
	CreateDirectoryW(ceils, NULL);
	_snwprintf(exe, BUF - 1, L"%ls\\%ls", pdir, prel);
	exe[BUF - 1] = 0;
	GetModuleFileNameW(NULL, self, BUF);

	_snwprintf(ac_name, 63, L"athena.acproof.%lu", GetCurrentProcessId());
	hr = CreateAppContainerProfile(ac_name, ac_name, L"Athena r1.9b proof", NULL, 0, &ac_sid);
	if (hr == HRESULT_FROM_WIN32(ERROR_ALREADY_EXISTS))
		hr = DeriveAppContainerSidFromAppContainerName(ac_name, &ac_sid);
	if (FAILED(hr)) {
		say(L"setup profile hr=0x%08lx", (unsigned long)hr);
		remove_tree(proof_run_dir);
		return 3;
	}
	if (ConvertSidToStringSidW(ac_sid, &sidstr)) {
		say(L"setup profile ok=1 name=%ls sid=%ls", ac_name, sidstr);
		LocalFree(sidstr);
	}
	g_run = set_access(proof_run_dir, FILE_ALL_ACCESS, GRANT_ACCESS);
	g_p = set_access(pdir, FILE_GENERIC_READ | FILE_GENERIC_EXECUTE, GRANT_ACCESS);
	g_c = set_access(cdir, FILE_GENERIC_READ | FILE_GENERIC_EXECUTE, GRANT_ACCESS);
	/* the probe child is this program: its own folder gets read and execute, taken back below */
	wcscpy(selfdir, self);
	if (wcsrchr(selfdir, L'\\'))
		*wcsrchr(selfdir, L'\\') = 0;
	g_self = _wcsicmp(selfdir, pdir) && _wcsicmp(selfdir, cdir) ? set_access(selfdir, FILE_GENERIC_READ | FILE_GENERIC_EXECUTE, GRANT_ACCESS) : 1;
	print_dacl(proof_run_dir);
	print_dacl(parent);
	if (!(g_run && g_p && g_c && g_self)) {
		proof_result(L"setup", 0, L"grants failed");
		goto cleanup;
	}

	/* repositories: ws; run\\ceil (assertion 5's parent repo). run\\ceil\\sub is not a repo. */
	proof_exec(0, L"init-ws", exe, L"init -q .", ws, t, 8 * BUF);
	proof_exec(0, L"init-ceil", exe, L"init -q .", ceilp, t, 8 * BUF);
	host_final(ws, fin, BUF);
	host_final(ceilp, finparent, BUF);
	say(L"fixture ws-final=%ls ceil-parent-final=%ls", fin, finparent);

	/* 1: premise probe inside */
	_snwprintf(probeexe, BUF - 1, L"%ls", self);
	code = proof_exec(1, L"probe", probeexe, L"probe", ws, t, 8 * BUF);
	{
		int ac = wcsstr(t, L"child-token appcontainer=1") != NULL;
		int dos = wcsstr(t, L"gfp target=cwd vol=DOS name=NORMALIZED ret=0 err=5") != NULL;
		int nt = wcsstr(t, L"gfp target=cwd vol=NT name=NORMALIZED ret=") != NULL && wcsstr(t, L"gfp target=cwd vol=NT name=NORMALIZED ret=0 ") == NULL;
		proof_result(L"1", ac && dos && nt, L"appcontainer=%d dosDenied=%d ntOk=%d (the premise: DOS denied with err 5, NT works)", ac, dos, nt);
	}

	/* 2: control, athena.1 */
	_snwprintf(exe, BUF - 1, L"%ls\\%ls", cdir, crel);
	code = proof_exec(1, L"control-toplevel", exe, L"rev-parse --show-toplevel", ws, t, 8 * BUF);
	proof_result(L"2", code == 128 && wcsstr(t, L"Unable to read current working directory"), L"exit=%lu out=%ls", code, t);

	/* 3: patched toplevel */
	_snwprintf(exe, BUF - 1, L"%ls\\%ls", pdir, prel);
	code = proof_exec(1, L"patched-toplevel", exe, L"rev-parse --show-toplevel", ws, t, 8 * BUF);
	proof_result(L"3", code == 0 && !wcscmp(t, fin),
		     L"exit=%lu want=%ls out=%ls", code, fin, t);

	/* 4: subdirectory */
	code = proof_exec(1, L"prefix", exe, L"rev-parse --show-prefix", sub, t, 8 * BUF);
	{
		int p4 = code == 0 && wcsstr(t, L"sub/") != NULL;
		DWORD c2 = proof_exec(1, L"status", exe, L"status --porcelain", sub, t, 8 * BUF);
		proof_result(L"4", p4 && c2 == 0, L"prefix exit=%lu sub=%d status exit=%lu", code, p4, c2);
	}

	/* 5: ceiling, from run\\ceil\\sub (no .git there; its parent run\\ceil is a repo) */
	{
		wchar_t canon[BUF], upper[2 * BUF], lower[2 * BUF], shortp[BUF], cshort[2 * BUF], bare[2 * BUF];
		int ok5 = 1, short_is_long;

		wcsncpy(canon, finparent, BUF - 1);
		canon[BUF - 1] = 0;
		fwd(canon);
		_snwprintf(upper, 2 * BUF - 1, L";%ls", canon);
		wcscpy(lower, upper);
		if (lower[1] >= L'A' && lower[1] <= L'Z')
			lower[1] = (wchar_t)(lower[1] - L'A' + L'a');
		if (!GetShortPathNameW(ceilp, shortp, BUF))
			shortp[0] = 0;
		fwd(shortp);
		_snwprintf(cshort, 2 * BUF - 1, L";%ls", shortp);
		short_is_long = !_wcsicmp(shortp, canon);

		/* the fixture is sound only if run\\ceil\\sub has no .git of its own and run\\ceil has one */
		{
			wchar_t g[BUF];
			int sub_git, par_git;
			_snwprintf(g, BUF - 1, L"%ls\\.git", ceils);
			sub_git = GetFileAttributesW(g) != INVALID_FILE_ATTRIBUTES;
			_snwprintf(g, BUF - 1, L"%ls\\.git", ceilp);
			par_git = GetFileAttributesW(g) != INVALID_FILE_ATTRIBUTES;
			say(L"ceiling fixture sub-has-git=%d parent-has-git=%d short=%ls short-equals-long=%d", sub_git, par_git,
			    shortp, short_is_long);
			ok5 &= !sub_git && par_git && shortp[0];
		}
		/* the control: no ceiling, git finds the parent repo */
		ok5 &= ceiling_case(exe, ceils, finparent, L"5-control-unset", NULL, 0, t);
		/* the launcher's spelling (leading ';', canonical uppercase long path): the ceiling holds */
		ok5 &= ceiling_case(exe, ceils, finparent, L"5-launcher-upper", upper, 1, t);
		/* leading ';' keeps the entry as given and the compare is case-sensitive: a lowercase drive does not match */
		ok5 &= ceiling_case(exe, ceils, finparent, L"5-leading-semi-lower", lower, 0, t);
		/* same for an 8.3 spelling, unless the volume has no short names (then it is the long path) */
		ok5 &= ceiling_case(exe, ceils, finparent, L"5-leading-semi-8.3", cshort, short_is_long ? 1 : 0, t);
		/* without the leading ';', git canonicalizes each entry with realpath: lowercase and 8.3 hold */
		_snwprintf(bare, 2 * BUF - 1, L"%ls", lower + 1);
		ok5 &= ceiling_case(exe, ceils, finparent, L"5-bare-lower", bare, 1, t);
		_snwprintf(bare, 2 * BUF - 1, L"%ls", cshort + 1);
		ok5 &= ceiling_case(exe, ceils, finparent, L"5-bare-8.3", bare, 1, t);
		proof_result(L"5", ok5, L"control finds parent; ;<UPPER long> holds; ;<lower> and ;<8.3> do not match (git finds parent); <lower> and <8.3> without ';' hold");
	}

	/* 6: junction inside ws: ws\\j -> run\\outside, and run\\outside is a repo.
	 * git -C j must resolve the junction: exit 0 and the target's canonical path, never .../ws/j. */
	_snwprintf(outside, BUF - 1, L"%ls\\outside", proof_run_dir);
	CreateDirectoryW(outside, NULL);
	proof_exec(0, L"init-outside", exe, L"init -q .", outside, t, 8 * BUF);
	_snwprintf(j, BUF - 1, L"%ls\\j", ws);
	if (make_junction(j, outside)) {
		wchar_t fo[BUF], gout[BUF];

		host_final(outside, fo, BUF);
		_snwprintf(gout, BUF - 1, L"%ls\\.git", outside);
		code = proof_exec(1, L"junction-in-ws", exe, L"-C j rev-parse --show-toplevel", ws, t, 8 * BUF);
		proof_result(L"6", code == 0 && fo[0] && !wcscmp(t, fo) && !wcsstr(t, L"/ws/j") &&
			     GetFileAttributesW(gout) != INVALID_FILE_ATTRIBUTES,
			     L"exit=%lu want exit 0 and %ls; out=%ls", code, fo, t);
	} else {
		proof_result(L"6", 0, L"could not make the junction");
	}

	/* 7: junction among ancestors: run\\janc -> run\\p, workspace run\\janc\\ws (ws is a repo).
	 * Either git resolves the junction (exit 0, the host's final path of ws), or it refuses with the ownership
	 * check, which names the resolved path in its safe.directory advice. The junction spelling must not appear,
	 * and the advice must not name any other path. */
	_snwprintf(janc, BUF - 1, L"%ls\\janc", proof_run_dir);
	if (make_junction(janc, parent)) {
		int ok7;
		const wchar_t *adv;

		_snwprintf(jws, BUF - 1, L"%ls\\ws", janc);
		code = proof_exec(1, L"junction-ancestor", exe, L"rev-parse --show-toplevel", jws, t, 8 * BUF);
		adv = wcsstr(t, L"safe.directory ");
		if (code == 0) {
			ok7 = !wcscmp(t, fin);
		} else {
			/* the advice ends the output; git quotes the path only when it needs quoting */
			if (adv && adv[15] == L'\'')
				adv++;
			ok7 = code == 128 && wcsstr(t, L"dubious ownership") && adv && !wcsncmp(adv + 15, fin, wcslen(fin)) &&
			      (adv[15 + wcslen(fin)] == 0 || adv[15 + wcslen(fin)] == L'\'');
		}
		ok7 = ok7 && !wcsstr(t, L"janc") && !has_bad_path(t);
		proof_result(L"7", ok7, L"exit=%lu want exit 0 + %ls, or exit 128 + dubious ownership + 'safe.directory %ls'; out=%ls",
			     code, fin, fin, t);
	} else {
		proof_result(L"7", 0, L"could not make the ancestor junction");
	}

	/* 8: subst drive on the run folder. The mapping is checked, the AppContainer child must start (its own
	 * 'started=1' line is not visible here, so a start failure shows as exit 0xffffffff), and git must give
	 * exactly the canonical C:/ path. */
	for (drive = L'W'; drive > L'D'; drive--) {
		wchar_t dn[3] = { drive, L':', 0 };
		if (QueryDosDeviceW(dn, dpath, BUF) == 0 && DefineDosDeviceW(0, dn, proof_run_dir)) {
			subst_done = 1;
			break;
		}
	}
	if (subst_done) {
		wchar_t sws[BUF], dn[3] = { drive, L':', 0 }, target[BUF], want[BUF];
		int mapped, started;
		DWORD attrs;

		_snwprintf(want, BUF - 1, L"\\??\\%ls", proof_run_dir);
		mapped = QueryDosDeviceW(dn, target, BUF) != 0 && !_wcsicmp(target, want);
		_snwprintf(sws, BUF - 1, L"%lc:\\p\\ws", drive);
		attrs = GetFileAttributesW(sws);
		say(L"subst drive=%lc: target=%ls want=%ls mapped=%d cwd-visible=%d", drive, target, want, mapped,
		    attrs != INVALID_FILE_ATTRIBUTES);
		code = proof_exec(1, L"subst", exe, L"rev-parse --show-toplevel", sws, t, 8 * BUF);
		started = code != 0xffffffff;
		proof_result(L"8", mapped && attrs != INVALID_FILE_ATTRIBUTES && started &&
			     ((code == 0 && !wcscmp(t, fin)) ||
			      (code == 128 && wcsstr(t, L"Unable to read current working directory: Permission denied"))),
			     L"drive=%lc: mapped=%d started=%d exit=%lu want exit 0 and %ls, or exit 128 and the cwd error; out=%ls", drive, mapped,
			     started, code, fin, t);
	} else {
		proof_result(L"8", 0, L"no free drive letter for the test-only subst drive");
	}

	/* 9: another volume. The elevated setup (run-proof-as-std.ps1) created and initialised dws on D: and passes it.
	 * Here: the folder and its .git must exist, the AppContainer gets access to that folder only, and git inside
	 * must fail closed with exit 128 and "Unable to read current working directory: Permission denied". */
	if (!dws || !dws[0] || GetFileAttributesW(L"D:\\") == INVALID_FILE_ATTRIBUTES) {
		proof_result(L"9", 0, L"no per-run folder on D: was passed, or D:\\ is not on this runner: not proven");
	} else {
		wchar_t dgit[BUF];
		int d_dir, d_git, g_d;

		_snwprintf(dgit, BUF - 1, L"%ls\\.git", dws);
		d_dir = (GetFileAttributesW(dws) & FILE_ATTRIBUTE_DIRECTORY) != 0 && GetFileAttributesW(dws) != INVALID_FILE_ATTRIBUTES;
		d_git = GetFileAttributesW(dgit) != INVALID_FILE_ATTRIBUTES;
		g_d = d_dir && d_git ? set_access(dws, FILE_ALL_ACCESS, GRANT_ACCESS) : 0;
		say(L"other-volume dir=%ls exists=%d has-git=%d granted=%d", dws, d_dir, d_git, g_d);
		if (!(d_dir && d_git && g_d)) {
			proof_result(L"9", 0, L"%ls was not created, not initialised, or not granted: not proven", dws);
		} else {
			code = proof_exec(1, L"other-volume", exe, L"rev-parse --show-toplevel", dws, t, 8 * BUF);
			proof_result(L"9", code == 128 && wcsstr(t, L"Unable to read current working directory: Permission denied") &&
				     !has_bad_path(t),
				     L"exit=%lu want exit 128 + 'Unable to read current working directory: Permission denied'; out=%ls", code, t);
		}
		if (g_d)
			set_access(dws, FILE_ALL_ACCESS, REVOKE_ACCESS);
	}
	/* 9 (trace): GIT_TRACE_SETUP=1 for a RUN_SETUP builtin (status; rev-parse skips trace_repo_setup); no line may name an NT path. */
	SetEnvironmentVariableW(L"GIT_TRACE_SETUP", L"1");
	code = proof_exec(1, L"trace-setup", exe, L"status --porcelain", ws, t, 8 * BUF);
	proof_result(L"9t", code == 0 && wcsstr(t, L"setup:") && !has_bad_path(t), L"exit=%lu trace has setup lines=%d bad NT path=%d",
		     code, wcsstr(t, L"setup:") != NULL, has_bad_path(t));
	SetEnvironmentVariableW(L"GIT_TRACE_SETUP", NULL);

	/* 10a: outside an AppContainer, patched git works as usual */
	code = proof_exec(0, L"outside-toplevel", exe, L"rev-parse --show-toplevel", ws, t, 8 * BUF);
	proof_result(L"10a", code == 0 && !wcscmp(t, fin), L"exit=%lu want=%ls out=%ls", code, fin, t);

cleanup:
	if (subst_done) {
		wchar_t dn[3] = { drive, L':', 0 };
		int removed = DefineDosDeviceW(DDD_REMOVE_DEFINITION | DDD_EXACT_MATCH_ON_REMOVE, dn, proof_run_dir);
		ok &= removed;
		say(L"subst removed=%d drive=%lc:", removed, drive);
	}
	if (g_self && _wcsicmp(selfdir, pdir) && _wcsicmp(selfdir, cdir))
		ok &= set_access(selfdir, FILE_GENERIC_READ | FILE_GENERIC_EXECUTE, REVOKE_ACCESS);
	if (g_c)
		ok &= set_access(cdir, FILE_GENERIC_READ | FILE_GENERIC_EXECUTE, REVOKE_ACCESS);
	if (g_p)
		ok &= set_access(pdir, FILE_GENERIC_READ | FILE_GENERIC_EXECUTE, REVOKE_ACCESS);
	if (g_run)
		ok &= set_access(proof_run_dir, FILE_ALL_ACCESS, REVOKE_ACCESS);
	remove_tree(proof_run_dir);
	ok &= GetFileAttributesW(proof_run_dir) == INVALID_FILE_ATTRIBUTES;
	hr = DeleteAppContainerProfile(ac_name);
	ok &= SUCCEEDED(hr);
	FreeSid(ac_sid);
	proof_result(L"cleanup", ok, L"profile-hr=0x%08lx", (unsigned long)hr);
	say(L"proof-end fail=%d", proof_fail);
	return proof_fail ? 1 : 0;
}

int wmain(int argc, wchar_t **argv)
{
	if (argc == 2 && !wcscmp(argv[1], L"probe"))
		return probe();
	if (argc == 4 && !wcscmp(argv[1], L"launch"))
		return launch(argv[2], argv[3]);
	if ((argc == 6 || argc == 7) && !wcscmp(argv[1], L"proof"))
		return proof(argv[2], argv[3], argv[4], argv[5], argc == 7 ? argv[6] : NULL);
	fwprintf(stderr, L"usage: acprobe launch <bin folder> <git copy folder> | acprobe probe | acprobe proof <patched folder> <athena.1 folder> <patched git.exe relative> <athena.1 git.exe relative> [<per-run folder on D:>]\n");
	return 2;
}
