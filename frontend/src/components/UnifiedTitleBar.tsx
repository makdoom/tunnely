
import logo from "@/assets/logo.svg";
import { Moon, Sun } from "lucide-react";
import { Button } from "@/components/ui/button";

type UnifiedTitlebarProps = {
  theme: "dark" | "light";
  onToggleTheme: () => void;
}


const UnifiedTitleBar = ({ theme, onToggleTheme }: UnifiedTitlebarProps) => {

  return (
    <header
      className="flex h-12 pt-1 items-center bg-surface-container-low border-b border-border px-4 pl-22 justify-between select-none"
      style={{ ["--wails-draggable" as string]: "drag" }}
    >
      <div className="flex items-center gap-x-1">
        <img src={logo} className="size-6" />
        <h1 className="text-sm font-medium text-primary select-none">Tunnely</h1>
      </div>

      <div>center</div>

      <div
        className="flex shrink-0 items-center gap-2"
        style={{ ["--wails-draggable" as string]: "no-drag" }}
      >
        <Button
          type="button"
          variant="secondary"
          size="icon"
          onClick={onToggleTheme}
          className="h-7 w-7 rounded-[6px] border border-border text-muted-foreground hover:text-foreground"
          aria-label={theme === "dark" ? "Switch to light mode" : "Switch to dark mode"}
          title={theme === "dark" ? "Switch to light mode" : "Switch to dark mode"}
        >
          {theme === "dark" ? (
            <Sun className="h-3.5 w-3.5" strokeWidth={1.75} />
          ) : (
            <Moon className="h-3.5 w-3.5" strokeWidth={1.75} />
          )}
        </Button>
      </div>
    </header>
  )
}

export default UnifiedTitleBar