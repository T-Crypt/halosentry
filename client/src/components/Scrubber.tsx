import { useEffect, useState } from "react";

/**
 * Horizon player for the contagion projection: an hour cursor plus play/pause.
 * Shared by the topology and dashboard views so both scrub the same 0-72h grid.
 */
export function useHorizonPlayer(max: number) {
  const [hour, setHour] = useState(0);
  const [playing, setPlaying] = useState(false);

  useEffect(() => {
    if (!playing) return;
    const id = setInterval(() => setHour((h) => (h >= max ? 0 : h + 1)), 110);
    return () => clearInterval(id);
  }, [playing, max]);

  useEffect(() => {
    if (hour > max) setHour(max);
  }, [max, hour]);

  return { hour, setHour, playing, setPlaying };
}

export function Scrubber({
  hour,
  max,
  onChange,
  playing,
  onTogglePlay,
}: {
  hour: number;
  max: number;
  onChange: (hour: number) => void;
  playing: boolean;
  onTogglePlay: () => void;
}) {
  return (
    <div className="flex items-center gap-3">
      <button
        onClick={onTogglePlay}
        aria-label={playing ? "Pause projection" : "Play projection"}
        aria-pressed={playing}
        className={`flex size-7 shrink-0 items-center justify-center rounded-md border transition-colors ${
          playing ? "border-glow-cyan/50 bg-glow-cyan/10 text-glow-cyan" : "border-edge text-mist hover:text-snow"
        }`}
      >
        <svg width="11" height="11" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true">
          {playing ? <path d="M7 5h4v14H7zM13 5h4v14h-4z" /> : <path d="M8 5v14l11-7z" />}
        </svg>
      </button>
      <input
        type="range"
        className="scrubber min-w-0 flex-1"
        min={0}
        max={max}
        step={1}
        value={hour}
        onChange={(e) => onChange(Number(e.target.value))}
        aria-label="Projection hour"
      />
      <span className="mono w-24 shrink-0 text-right text-[11px] text-snow">
        T+{hour}h <span className="text-faint">/ {max}h</span>
      </span>
    </div>
  );
}