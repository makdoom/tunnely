export function App() {
  return (
    <div className="flex h-screen w-screen flex-col bg-zinc-950 text-zinc-100">
      <header className="flex h-11 items-center border-b border-zinc-800 px-4 pl-20 text-sm font-medium text-zinc-300 select-none">
        Tunnely
      </header>
      <main className="flex flex-1 items-center justify-center p-6">
        <div className="text-center">
          <h1 className="text-xl font-semibold tracking-tight text-zinc-100">
            Tunnely
          </h1>
          <p className="mt-1 text-sm text-zinc-400">
            Your servers. One workspace.
          </p>
        </div>
      </main>
    </div>
  );
}

export default App;
