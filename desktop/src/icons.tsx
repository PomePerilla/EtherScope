import type { CSSProperties } from "react";
const paths: Record<string, string> = {
  timeline:'M2 5h16M2 10h16M2 15h16M6 2v16M8 7h5M11 12h5',
  marker:'M5 3h10v14l-5-3-5 3Z',
  layers:'m10 2 8 4-8 4-8-4Zm-8 9 8 4 8-4M2 15l8 4 8-4',
  skip:'M4 4v12M16 4l-9 6 9 6Z',
  pause:'M7 4v12M13 4v12',
  loop:'M16 6H6l3-3M4 14h10l-3 3M16 6v5M4 14V9',
  start: "m7 4 10 6-10 6Z",
  stop: "M5 5h10v10H5Z",
  open: "M2 6h6l2 2h8l-3 8H2ZM2 6V4h6l2 2h6v2",
  save: "M3 3h12l2 2v12H3ZM6 3v5h7V3M6 17v-6h8v6",
  refresh: "M16 7a6 6 0 1 0 0 6M16 3v4h-4",
  filter: "M3 4h14l-5 6v6l-4 2v-8Z",
  tcp: "M3 5h5v5H3ZM12 10h5v5h-5ZM8 7h4v6M5 10v5h7",
  application: "M4 2h8l4 4v12H4ZM12 2v5h4M7 10h6M7 13h6",
  key: "M8 11a4 4 0 1 1 3-3l7 7-2 2-2-2-2 1-2-3Z",
  record: "M5 4h10v12H5ZM8 7h4v6H8Z",
  chart: "M3 2v15h15M6 13V9M10 13V5M14 13V7",
  help: "M7 7a3 3 0 1 1 4 3c-1 1-1 1-1 2M10 15v.2M18 10a8 8 0 1 1-16 0 8 8 0 0 1 16 0",
  locate: "M10 2v3M10 15v3M2 10h3M15 10h3M15 10a5 5 0 1 1-10 0 5 5 0 0 1 10 0",
  copy: "M7 6h10v12H7ZM3 14V2h10v2",
  undo: "M7 3 2 7l5 4M2 7h9a6 6 0 0 1 6 6",
  search: "M13 13l5 5M15 9A6 6 0 1 1 3 9a6 6 0 0 1 12 0",
  close: "m5 5 10 10M15 5 5 15",
  float: "M8 3H3v14h14v-5M10 3h7v7M17 3l-9 9",
  dock: "M3 3h14v14H3ZM11 3v14",
  settings: "M3 5h14M3 10h14M3 15h14M7 3v4M13 8v4M8 13v4",
  more: "M4 10h.1M10 10h.1M16 10h.1",
  follow: "m4 4 6 6-6 6M10 4l6 6-6 6",
  warning: "m10 2 8 15H2ZM10 7v4M10 14v.1",
};
export function Icon({ name, style }: { name: string; style?: CSSProperties }) {
  return (
    <svg
      className="icon"
      width="20"
      height="20"
      viewBox="0 0 20 20"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.8"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
      style={style}
    >
      <path d={paths[name] || paths.help} />
    </svg>
  );
}
