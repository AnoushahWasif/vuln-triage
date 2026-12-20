import { useState, type DragEvent } from 'react';

interface Props {
  busy: boolean;
  onFile: (file: File) => void;
  onCancel: () => void;
}

export function Upload({ busy, onFile, onCancel }: Props) {
  const [dragging, setDragging] = useState(false);

  function pick(files: FileList | null) {
    const file = files?.[0];
    if (file !== undefined) {
      onFile(file);
    }
  }

  function drop(event: DragEvent) {
    event.preventDefault();
    setDragging(false);
    pick(event.dataTransfer.files);
  }

  return (
    <section
      aria-label="Upload"
      className={dragging ? 'upload dragging' : 'upload'}
      onDragOver={(event) => {
        event.preventDefault();
        setDragging(true);
      }}
      onDragLeave={() => setDragging(false)}
      onDrop={drop}
    >
      <label htmlFor="file">Lockfile or SBOM</label>
      <input
        id="file"
        type="file"
        onChange={(event) => {
          pick(event.target.files);
          // Lets the same file be chosen again after a fix or a cancel.
          event.target.value = '';
        }}
      />
      <p className="hint">
        requirements.txt, uv.lock, poetry.lock, package-lock.json, or CycloneDX or SPDX JSON, up to 5 MB. You can also
        drop it here. The file goes only to the vuln-triage server you started; package names, versions and advisory ids
        are looked up at OSV, FIRST and CISA.
      </p>
      {busy && (
        <button type="button" onClick={onCancel}>
          Cancel
        </button>
      )}
    </section>
  );
}
