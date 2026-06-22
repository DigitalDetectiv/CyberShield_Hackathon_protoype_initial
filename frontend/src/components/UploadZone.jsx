// src/components/UploadZone.jsx
import { useRef, useState } from 'react'
import { Upload, FileWarning } from 'lucide-react'

export default function UploadZone({ onUpload, uploading }) {
  const ref = useRef(null)
  const [drag, setDrag] = useState(false)
  const [skipDynamic, setSkipDynamic] = useState(false)

  const handleFile = (file) => {
    if (!file) return
    if (!file.name.endsWith('.apk')) {
      alert('Please upload an .apk file')
      return
    }
    onUpload(file, skipDynamic)
  }

  const onDrop = (e) => {
    e.preventDefault()
    setDrag(false)
    handleFile(e.dataTransfer.files[0])
  }

  return (
    <div className="space-y-3">
      <div
        onClick={() => !uploading && ref.current.click()}
        onDragOver={e => { e.preventDefault(); setDrag(true) }}
        onDragLeave={() => setDrag(false)}
        onDrop={onDrop}
        className={`
          border-2 border-dashed rounded-xl p-12 text-center cursor-pointer
          transition-all duration-200
          ${drag ? 'border-blue-400 bg-blue-900/20' : 'border-slate-600 hover:border-blue-500 hover:bg-slate-800'}
          ${uploading ? 'opacity-50 cursor-not-allowed' : ''}
        `}
      >
        <input
          ref={ref} type="file" accept=".apk"
          className="hidden"
          onChange={e => handleFile(e.target.files[0])}
        />
        <Upload className="mx-auto mb-4 text-blue-400" size={40} />
        <p className="text-white font-semibold text-lg mb-1">
          {uploading ? 'Uploading...' : 'Drop APK here or click to browse'}
        </p>
        <p className="text-slate-400 text-sm">
          Accepts .apk files · Forensic copy created automatically
        </p>
      </div>

      <label className="flex items-center gap-2 text-sm text-slate-400 cursor-pointer select-none">
        <input
          type="checkbox"
          checked={skipDynamic}
          onChange={e => setSkipDynamic(e.target.checked)}
          className="accent-blue-500"
        />
        Skip dynamic analysis (faster — no MobSF needed)
      </label>
    </div>
  )
}
