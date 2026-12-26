import type { Metadata } from "next";
import { Inter, JetBrains_Mono } from "next/font/google";
import { AuthProvider } from "@/components/AuthProvider";
import "./globals.css";

const inter = Inter({
  subsets: ["latin"],
  variable: "--font-inter",
  display: "swap",
});

const jetbrainsMono = JetBrains_Mono({
  subsets: ["latin"],
  variable: "--font-jetbrains-mono",
  display: "swap",
});

export const metadata: Metadata = {
  title: "VibeGuard — Security & Product Quality Workbench",
  description:
    "Hybrid security and product-quality scanner for AI-generated web applications.",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html
      lang="en"
      className={`${inter.variable} ${jetbrainsMono.variable} dark`}
    >
      <body className="min-h-screen bg-[#08090A] font-sans text-[#F7F8F8] antialiased selection:bg-[#5E6AD2]/30 selection:text-[#F7F8F8]">
        <AuthProvider>{children}</AuthProvider>
      </body>
    </html>
  );
}
