import type { Metadata } from "next";
import "./globals.css";
import { SessionProvider } from "@/components/session";

export const metadata: Metadata = {
  title: { default: "AgentGuard Cloud", template: "%s · AgentGuard Cloud" },
  description: "Continuous security scanning for AI agent configuration in your GitHub repositories.",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body>
        <SessionProvider>{children}</SessionProvider>
      </body>
    </html>
  );
}
