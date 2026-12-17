import type { ReactNode } from "react";
import { useUI } from "../App";
import { Field } from "./components";

// The simple table and input the first console views used. New views use DataTable and Field.

/** A table of cells, or the empty state. */
export function Table({ head, rows, empty }: { head: string[]; rows: ReactNode[][]; empty?: string }) {
  const { t } = useUI();
  if (rows.length === 0) return <p className="gh-admin-muted">{empty ?? t("admin.none")}</p>;
  return (
    <div className="gh-admin-tablewrap">
      <table className="gh-admin-table">
        <thead>
          <tr>
            {head.map((h, i) => (
              <th key={i} scope="col">
                {h}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((r, i) => (
            <tr key={i}>
              {r.map((c, j) => (
                <td key={j}>{c}</td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

/** A labelled text input. */
export function Input(props: { label: string; value: string; onChange: (v: string) => void; type?: string; required?: boolean; placeholder?: string }) {
  return <Field label={props.label} value={props.value} onChange={props.onChange} type={props.type as "text"} required={props.required} placeholder={props.placeholder} />;
}
