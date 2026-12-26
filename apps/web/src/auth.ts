import NextAuth from "next-auth";
import GitHub from "next-auth/providers/github";

interface GitHubProfileFields {
  login?: string;
  avatar_url?: string;
}

function extractGitHubProfile(profile: unknown): GitHubProfileFields {
  if (!profile || typeof profile !== "object") {
    return {};
  }
  const record = profile as Record<string, unknown>;
  return {
    login: typeof record.login === "string" ? record.login : undefined,
    avatar_url:
      typeof record.avatar_url === "string" ? record.avatar_url : undefined,
  };
}

export const { handlers, auth, signIn, signOut } = NextAuth({
  trustHost: true,
  providers: [
    GitHub({
      authorization: {
        params: {
          // Add `repo` scope here if private repository listing/cloning is enabled later.
          scope: "read:user user:email",
        },
      },
    }),
  ],
  callbacks: {
    jwt({ token, account, profile }) {
      if (account?.access_token) {
        token.accessToken = account.access_token;
      }
      if (profile) {
        const gh = extractGitHubProfile(profile);
        if (gh.login) {
          token.username = gh.login;
        }
        if (gh.avatar_url) {
          token.avatarUrl = gh.avatar_url;
        }
      }
      if (!token.avatarUrl && typeof token.picture === "string") {
        token.avatarUrl = token.picture;
      }
      return token;
    },
    session({ session, token }) {
      if (session.user) {
        session.user.username = token.username;
        session.user.avatarUrl =
          token.avatarUrl ?? session.user.image ?? undefined;
      }
      if (token.accessToken) {
        session.accessToken = token.accessToken;
      }
      return session;
    },
  },
});
