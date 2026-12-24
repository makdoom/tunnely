import UnifiedTitleBar from "@/components/UnifiedTitleBar"
import { useState } from "react";

const WorkspaceShell = () => {
  const [theme, setTheme] = useState<"dark" | "light">("dark");

  return (
    <div className="flex h-screen w-screen flex-col bg-background">
      <UnifiedTitleBar
        theme={theme}
        onToggleTheme={() => setTheme((prev) => (prev === "dark" ? "light" : "dark"))}
      />


    </div>
  )
}

export default WorkspaceShell