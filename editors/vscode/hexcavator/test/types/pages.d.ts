// What a page's scripts share: each is a plain <script>, and sees what the
// ones before it declared. To the type checker each is a module of its own
// (they are, to the tests), so what they share is named here.

declare function acquireVsCodeApi(): { postMessage(message: any): void; getState(): any; setState(state: any): any };

type Api = ReturnType<typeof acquireVsCodeApi>;

interface Window {
  acquireVsCodeApi: typeof acquireVsCodeApi;
  /** The page's own API object, for loading.js's Cancel. */
  __hexcVscode: Api;
  hexcSymbolContext: typeof hexcSymbolContext;
  hexcSymbolLink: typeof hexcSymbolLink;
  hexcSymbolCell: typeof hexcSymbolCell;
}

// page.js
declare function hexcSymbolContext(file: string, name: string, kind?: string): string;
declare function hexcSymbolLink(file: string, name: string, kind?: string): string | HTMLElement;
declare function hexcSymbolCell(file: string, name: string, kind?: string): { text: string; sort: string; node: () => string | HTMLElement };

// The events the pages listen to come from elements.
interface EventTarget {
  tagName?: string;
  closest?: Element["closest"];
}

// table.js: what sortableTable returns.
interface HTMLTableElement {
  list?: any;
  filter?: (test: (row: any) => boolean) => void;
  shown?: () => any[];
  came?: (from?: number, to?: number) => void;
  paged?: () => { filter: string; sort: string | null; desc: boolean };
}

declare const baseName: typeof import("../../media/format.js").baseName;
declare const csvText: typeof import("../../media/format.js").csvText;
declare const formatSize: typeof import("../../media/format.js").formatSize;
declare const exampleLinks: typeof import("../../media/format.js").exampleLinks;
declare const plural: typeof import("../../media/format.js").plural;

declare const Extent: typeof import("../../media/list.js").Extent;
declare const PagedRows: typeof import("../../media/list.js").PagedRows;
declare const RowList: typeof import("../../media/list.js").RowList;
declare const findOnly: typeof import("../../media/list.js").findOnly;
declare const gradually: typeof import("../../media/list.js").gradually;
declare const hexList: typeof import("../../media/list.js").hexList;
declare const liveLists: typeof import("../../media/list.js").liveLists;
declare const scan: typeof import("../../media/list.js").scan;
declare const sorted: typeof import("../../media/list.js").sorted;
declare const treeKeys: typeof import("../../media/list.js").treeKeys;

declare const cellText: typeof import("../../media/table.js").cellText;
declare const naturalKey: typeof import("../../media/table.js").naturalKey;
declare const sortableTable: typeof import("../../media/table.js").sortableTable;
declare const tablesOf: typeof import("../../media/table.js").tablesOf;

declare const SHAPES: typeof import("../../media/shapes.js").SHAPES;

declare const arcPath: typeof import("../../media/treemap.js").arcPath;
declare const colorFor: typeof import("../../media/treemap.js").colorFor;
declare const domainOf: typeof import("../../media/treemap.js").domainOf;
declare const diffColor: typeof import("../../media/treemap.js").diffColor;
declare const formatBytes: typeof import("../../media/treemap.js").formatBytes;
declare const layoutNested: typeof import("../../media/treemap.js").layoutNested;
declare const percent: typeof import("../../media/treemap.js").percent;
declare const rowAt: typeof import("../../media/treemap.js").rowAt;
declare const rowValue: typeof import("../../media/treemap.js").rowValue;
declare const signedValue: typeof import("../../media/treemap.js").signedValue;
declare const sortBy: typeof import("../../media/treemap.js").sortBy;
declare const sunburst: typeof import("../../media/treemap.js").sunburst;

declare const CHIPS: typeof import("../../media/report-options.js").CHIPS;
declare const movedLevel: typeof import("../../media/report-options.js").movedLevel;
declare const reportOptions: typeof import("../../media/report-options.js").reportOptions;
declare const sourceLabel: typeof import("../../media/report-options.js").sourceLabel;
declare const withLevel: typeof import("../../media/report-options.js").withLevel;
declare const withoutLevel: typeof import("../../media/report-options.js").withoutLevel;

declare const edgePath: typeof import("../../media/graph.js").edgePath;
declare const layoutGraph: typeof import("../../media/graph.js").layoutGraph;

declare const annotate: typeof import("../../media/disasm.js").annotate;
declare const isSymbolLevel: typeof import("../../media/disasm.js").isSymbolLevel;
declare const isSymbolName: typeof import("../../media/disasm.js").isSymbolName;
declare const registerFamily: typeof import("../../media/disasm.js").registerFamily;
declare const irParts: typeof import("../../media/disasm.js").irParts;
