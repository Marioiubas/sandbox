#!/usr/bin/env python3
"""Tests for clean.sh with made-up tokens (standard library only).

  python3 -I integrations/github-action/test_clean.py
"""
import os
import subprocess
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
KEY = "http.https://github.com/.extraheader"
TOKEN = "AUTHORIZATION: basic bm90LWEtdG9rZW4="


class Clean(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.ws, self.temp = (os.path.join(self.tmp.name, d) for d in ("work space", "temp"))
        for d in (self.ws, self.temp):
            os.makedirs(d)
        self.env = {"PATH": os.environ["PATH"], "HOME": self.tmp.name, "RUNNER_TEMP": self.temp}
        self.git("init", "-q", self.ws)

    def git(self, *args, check=True):
        r = subprocess.run(["git", *args], env=self.env, capture_output=True, text=True, check=check)
        return r.stdout.strip()

    def clean(self):
        return subprocess.run([os.path.join(HERE, "clean.sh"), self.ws, self.ws], env=self.env,
                              capture_output=True, text=True)

    def held(self):
        """Every file under the workspace and the temp directory with a token."""
        r = subprocess.run(["grep", "-rlE", "bm90LWEtdG9rZW4=|git-credentials-", self.ws, self.temp],
                           capture_output=True, text=True)
        return r.stdout.split("\n")[:-1]

    def test_a_workspace_without_a_token_is_left_as_it_is(self):
        self.git("-C", self.ws, "config", "user.name", "someone")
        r = self.clean()
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
        self.assertEqual(self.git("-C", self.ws, "config", "user.name"), "someone")

    def test_a_directory_that_is_no_repository_is_fine(self):
        r = subprocess.run([os.path.join(HERE, "clean.sh"), self.temp], env=self.env, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)

    def test_every_repository_in_the_workspace_loses_its_token(self):
        self.git("init", "-q", os.path.join(self.ws, "nested"))
        sub = os.path.join(self.ws, ".git/modules/a sub")
        self.git("init", "-q", "--bare", sub)
        for f in (".git/config", "nested/.git/config", ".git/modules/a sub/config"):
            self.git("config", "--file", os.path.join(self.ws, f), KEY, TOKEN)
            self.git("config", "--file", os.path.join(self.ws, f), "--add", KEY, TOKEN)
        self.assertEqual(len(self.held()), 3)
        r = self.clean()
        self.assertEqual((r.returncode, self.held()), (0, []), r.stderr + r.stdout)

    def test_a_token_in_a_file_that_the_configuration_includes_goes_too(self):
        creds = os.path.join(self.temp, "git-credentials-1b2c.config")
        self.git("config", "--file", creds, KEY, TOKEN)
        self.git("-C", self.ws, "config", f"includeIf.gitdir:{self.ws}/.git.path", creds)
        self.git("-C", self.ws, "config", "include.path", "../mine.config")
        self.assertEqual(len(self.held()), 2)
        r = self.clean()
        self.assertEqual((r.returncode, self.held()), (0, []), r.stderr + r.stdout)
        self.assertEqual(self.git("-C", self.ws, "config", "--local", "include.path"), "../mine.config")

    def test_the_key_of_an_ssh_checkout_goes_and_other_ssh_commands_stay(self):
        key = os.path.join(self.temp, "3f0c")
        with open(key, "w") as f:
            f.write("not a key\n")
        nested = os.path.join(self.ws, "nested")
        self.git("init", "-q", nested)
        self.git("-C", nested, "config", "core.sshCommand", "ssh -4")
        self.git("-C", self.ws, "config", "core.sshCommand", '"/usr/bin/ssh" -i "$RUNNER_TEMP/3f0c" -o CheckHostIP=no')
        r = self.clean()
        self.assertEqual((r.returncode, os.path.exists(key)), (0, False), r.stderr + r.stdout)
        self.assertEqual(self.git("-C", self.ws, "config", "core.sshCommand", check=False), "")
        self.assertEqual(self.git("-C", nested, "config", "core.sshCommand"), "ssh -4")

    def test_it_fails_when_a_token_is_left(self):
        self.git("config", "--global", KEY, TOKEN)
        r = self.clean()
        self.assertEqual(r.returncode, 1)
        self.assertIn("not starting the agent", r.stdout)
        self.assertNotIn("bm90", r.stdout + r.stderr, "it does not print it")

    def test_it_fails_however_much_comes_after_the_token(self):
        self.git("config", "--global", KEY, TOKEN)
        with open(os.path.join(self.tmp.name, ".gitconfig"), "a") as f:
            f.writelines(f'[http "https://h{i}.test/"]\n\textraheader = X-Trace: {i:060d}\n' for i in range(3000))
        self.assertEqual(self.clean().returncode, 1)

    def test_it_fails_when_an_address_holds_a_login(self):
        self.git("-C", self.ws, "remote", "add", "ssh", "ssh://git@example.test:22/a/b")
        self.git("-C", self.ws, "remote", "add", "user", "https://someone@example.test/a/b")
        self.assertEqual(self.clean().returncode, 0)
        self.git("-C", self.ws, "remote", "add", "x", "https://x-access-token:not-a-token@example.test/a/b")
        r = self.clean()
        self.assertEqual(r.returncode, 1)
        self.assertNotIn("not-a-token", r.stdout + r.stderr)

    def test_what_else_the_user_includes_stays(self):
        self.git("-C", self.ws, "config", "--add", "include.path", "/etc/own.config")
        self.git("-C", self.ws, "config", "--add", "include.path", os.path.join(self.temp, "git-credentials-1.config"))
        self.assertEqual(self.clean().returncode, 0)
        self.assertEqual(self.git("-C", self.ws, "config", "--get-all", "include.path"), "/etc/own.config")


if __name__ == "__main__":
    unittest.main()
