package gitexec

var fsckErrorIDs = []string{
	"badFilemode",
	"gitattributesSymlink",
	"gitignoreSymlink",
	"mailmapSymlink",
	"gitmodulesParse",
	"nulInCommit",
	"emptyName",
	"largePathname",
	"hasDot",
	"hasDotdot",
	"hasDotgit",
	"fullPathname",
	"zeroPaddedFilemode",
	"nullSha1",
}

func FsckArgs() []string {
	args := []string{"-c", "transfer.fsckObjects=true"}
	for _, id := range fsckErrorIDs {
		args = append(args, "-c", "fetch.fsck."+id+"=error")
	}
	return args
}

func networkFetchArgs(fetch ...string) []string {
	args := append(FsckArgs(),
		"-c", "fetch.unpackLimit=1",
		"-c", "transfer.unpackLimit=1",
		"-c", "pack.threads=1",
		"-c", "core.bigFileThreshold=1m",
	)
	return append(args, fetch...)
}
