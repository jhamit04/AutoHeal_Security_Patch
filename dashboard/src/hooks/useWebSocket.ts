import { useEffect, useRef, useState, useCallback } from 'react'
import { Job } from '../api/client'

type WSEvent = {
  event: string
  job_id?: string
  data?: Job
  timestamp: string
}

export function useWebSocket(onMessage?: (event: WSEvent) => void) {
  const [connected, setConnected] = useState(false)
  const [lastMessage, setLastMessage] = useState<WSEvent | null>(null)
  const wsRef = useRef<WebSocket | null>(null)
  const reconnectTimer = useRef<number>()
  const mountedRef = useRef(true)

  const connect = useCallback(() => {
    if (!mountedRef.current) return
    const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:'
    const wsUrl = `${protocol}//${window.location.host}/ws`
    const ws = new WebSocket(wsUrl)
    wsRef.current = ws

    ws.onopen = () => {
      if (!mountedRef.current) { ws.close(); return }
      setConnected(true)
      clearTimeout(reconnectTimer.current)
    }

    ws.onmessage = (e) => {
      try {
        const msg: WSEvent = JSON.parse(e.data)
        setLastMessage(msg)
        onMessage?.(msg)
      } catch (_) {}
    }

    ws.onclose = () => {
      setConnected(false)
      if (mountedRef.current) {
        reconnectTimer.current = window.setTimeout(connect, 3000)
      }
    }

    ws.onerror = () => {
      ws.close()
    }
  }, [onMessage])

  useEffect(() => {
    mountedRef.current = true
    connect()
    return () => {
      mountedRef.current = false
      clearTimeout(reconnectTimer.current)
      wsRef.current?.close()
    }
  }, [connect])

  return { connected, lastMessage }
}

export function useJobWebSocket(jobId: string) {
  const [job, setJob] = useState<Job | null>(null)
  const [connected, setConnected] = useState(false)

  useEffect(() => {
    const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:'
    const wsUrl = `${protocol}//${window.location.host}/ws/jobs/${jobId}`
    const ws = new WebSocket(wsUrl)

    ws.onopen = () => setConnected(true)
    ws.onmessage = (e) => {
      try {
        const msg = JSON.parse(e.data)
        if (msg.data) setJob(msg.data)
        else if (msg.job_id) setJob(msg)
      } catch (_) {}
    }
    ws.onclose = () => setConnected(false)

    return () => ws.close()
  }, [jobId])

  return { job, connected }
}
