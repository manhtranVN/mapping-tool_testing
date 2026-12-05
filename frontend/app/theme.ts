"use client";

import { createTheme } from "@mui/material/styles";

const theme = createTheme({
  palette: {
    mode: "light",
    primary: {
      main: "#2563eb",
      dark: "#1d4ed8",
      light: "#60a5fa",
      contrastText: "#ffffff",
    },
    secondary: {
      main: "#4f46e5",
      dark: "#4338ca",
      light: "#818cf8",
      contrastText: "#ffffff",
    },
    background: {
      default: "#f6f8fc",
      paper: "#ffffff",
    },
    text: {
      primary: "#0f172a",
      secondary: "#475569",
    },
    error: {
      main: "#b91c1c",
    },
    warning: {
      main: "#b45309",
    },
    success: {
      main: "#166534",
    },
    divider: "#e5e7eb",
  },
  typography: {
    fontFamily:
      "Inter, ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, Arial, sans-serif",
    h1: {
      fontSize: "1.875rem",
      fontWeight: 800,
      letterSpacing: "-0.02em",
      color: "#0f172a",
    },
    h2: {
      fontSize: "1.875rem",
      fontWeight: 700,
      color: "#0f172a",
    },
    h3: {
      fontSize: "1.125rem",
      fontWeight: 700,
      color: "#0f172a",
    },
    body2: {
      fontSize: "0.875rem",
      color: "#475569",
    },
  },
  shape: {
    borderRadius: 12,
  },
  components: {
    MuiCard: {
      styleOverrides: {
        root: {
          borderRadius: 14,
          border: "1px solid #e5e7eb",
          boxShadow: "0 8px 24px rgba(2, 6, 23, 0.05)",
        },
      },
    },
    MuiButton: {
      styleOverrides: {
        root: {
          textTransform: "none",
          fontWeight: 600,
          borderRadius: 10,
          padding: "8px 16px",
        },
      },
    },
    MuiTextField: {
      styleOverrides: {
        root: {
          "& .MuiOutlinedInput-root": {
            borderRadius: 10,
          },
        },
      },
    },
    MuiSelect: {
      styleOverrides: {
        root: {
          borderRadius: 10,
        },
      },
    },
    MuiChip: {
      styleOverrides: {
        root: {
          fontWeight: 700,
          fontSize: "0.75rem",
        },
      },
    },
    MuiTableHead: {
      styleOverrides: {
        root: {
          "& .MuiTableCell-head": {
            backgroundColor: "#f8fafc",
            color: "#334155",
            fontWeight: 700,
            fontSize: "0.8125rem",
            letterSpacing: "0.3px",
            textTransform: "uppercase",
            borderBottom: "1px solid #e2e8f0",
          },
        },
      },
    },
    MuiTableBody: {
      styleOverrides: {
        root: {
          "& .MuiTableRow-root:nth-of-type(odd)": {
            backgroundColor: "#fcfdff",
          },
          "& .MuiTableRow-root:hover": {
            backgroundColor: "#f1f5ff",
          },
          "& .MuiTableCell-root": {
            borderBottom: "1px solid #f1f5f9",
            fontSize: "0.875rem",
            verticalAlign: "top",
          },
        },
      },
    },
  },
});

export default theme;
