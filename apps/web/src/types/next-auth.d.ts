import type { DefaultSession } from "next-auth";
import type { JWT as DefaultJWT } from "next-auth/jwt";

declare module "next-auth" {
  interface Session {
    accessToken?: string;
    user: {
      username?: string;
      avatarUrl?: string;
    } & DefaultSession["user"];
  }

  interface User {
    username?: string;
    avatarUrl?: string;
  }
}

declare module "next-auth/jwt" {
  interface JWT extends DefaultJWT {
    username?: string;
    avatarUrl?: string;
    accessToken?: string;
  }
}
