<!-- SPDX-License-Identifier: CC-BY-SA-4.0 -->
<!-- SPDX-FileCopyrightText: Lufox Digital GmbH -->

# Before a Fix Becomes Public

Read this before you push a branch that repairs a security weakness to a repository that others can read. It holds for
a reported vulnerability and for a weakness that you found yourself. When the project has a `SECURITY.md` with its own
steps, those come first. In a project that you do not maintain, report the weakness in private and push nothing.

Until section 4 tells you to push, keep the branch on your computer or in a private repository.

## What others can read

- **Every commit, not only the last one.** A later commit that corrects a sentence does not remove it from the earlier
  commit. After the push it is too late: the forge can still show a commit that a forced push replaced.
- The commit messages, code comments, test names, test data, documentation and change notes in these commits.
- The name of the branch, the text of the pull request, its comments and the CI logs.

## 1. Search the whole branch

In the commands, `<base>` is the target branch on the server after `git fetch`, for example `origin/main`. A local
`main` can hold commits that nobody else has, and the range would leave them out.

Read the branch as it is, before any rebase: a plain `git rebase` drops a change that exists only in a merge commit.
`-m` shows what each merge commit changed, which `git log -p` alone leaves out. Write all commits into a file outside
the repository and read it from the first to the last line:

```bash
git log -p -m --text --format='commit %h%n%B' <base>..<branch> > <file outside the repository>
```

Look for each sentence, comment, test name, file name and document that describes how the old code behaved, or how
somebody could use it. A search for single words such as "before" or "without" finds only a part. Open images and
archives of the branch yourself. Read the name of the branch too, and change it with `git branch -m <new name>` when
it describes the weakness.

## 2. Rebuild the commit that brought the sentence

Correct the text in the commit that introduced it, not in a new commit on top. This lists the commits that added or
removed a piece of text, the oldest first. The first line is the commit that introduced it. Take a piece that stands
on one line and holds no apostrophe:

```bash
git log -m --reverse --oneline -S'<text>' <base>..<branch>
```

`-S` reads the content of the files, not their names or the messages. For a file name, use
`git log -m --reverse --oneline <base>..<branch> -- ':/<path>'`. For a message, use
`git log --oneline --fixed-strings --grep='<text>'` with the same range.

When several commits need a correction, or when the branch holds a merge commit, build the branch anew. Bring it up to
date with `git merge <base>`. Then `git reset --soft <base>` keeps all changes, those of merge commits too, and
removes the commits. Correct the files, stage them with `git add`, and commit again. Without `git add`, the new commit
holds the old text.

Repeat section 1 on the new branch until no added line and no message describes how the old code could be used. Lines
that the branch removes are public already.

## 3. Write the texts that stay

- **Commit message, change note, pull request:** name the part of the software and the rule that holds now. Leave out
  how the old code could be used.
- **Test names:** name the rule that holds, for example "a user reads only the records of the own team".
- **"Before" in upgrade notes:** keep it neutral, and still tell the operator what to do. "The setting X is now
  checked at the start. Set X before you update" is enough.

Tell operators what they need, in the release notes and in the advisory:

- that the release repairs a security weakness, and how severe it is
- the affected versions and the first repaired version
- which settings or features have to be in use for an installation to be affected
- what to do after the update, for example to replace tokens or to check a log
- what helps until the update, or that nothing does

## 4. Push together with the release and the advisory

The difference of the code and the tests show what was repaired. Neutral words cannot hide that. Do not remove a test
or make its name unclear to hide it. Keep the time short in which the fix is public and no repaired version exists:

1. Finish the review and the tests while the branch is private.
2. Prepare the release and the draft of the advisory, with the affected versions and the first repaired version.
3. Get the approval of the maintainer for the push, the release and the advisory. They cannot be taken back.
4. Push, merge and release in one go.
5. Publish the advisory as soon as users can install the repaired version.
